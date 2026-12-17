package artifact

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync/atomic"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"github.com/klauspost/compress/zstd"
)

// Payload streams what produce writes, optionally zstd-compressed, as a
// reader: the upload payload of one attempt. Closing the reader stops the
// producer. ContentSize reports the uncompressed bytes produced once the
// stream has ended (for UploadTrailer.content_size_bytes).
type Payload struct {
	r       *io.PipeReader
	content atomic.Int64
	cancel  context.CancelFunc
}

// NewPayload starts produce in a goroutine. compression is "" or "zstd".
func NewPayload(ctx context.Context, compression string, produce func(ctx context.Context, w io.Writer) error) (*Payload, error) {
	if compression != CompressionNone && compression != CompressionZstd {
		return nil, fmt.Errorf("artifact: unsupported compression %q", compression)
	}
	ctx, cancel := context.WithCancel(ctx)
	pr, pw := io.Pipe()
	p := &Payload{r: pr, cancel: cancel}
	go func() {
		var w io.Writer = pw
		var enc *zstd.Encoder
		if compression == CompressionZstd {
			var err error
			// Two workers keep memory use moderate on small nodes.
			enc, err = zstd.NewWriter(pw, zstd.WithEncoderConcurrency(2), zstd.WithEncoderLevel(zstd.SpeedDefault))
			if err != nil {
				pw.CloseWithError(err)
				return
			}
			w = enc
		}
		err := produce(ctx, &countWriter{w: w, n: &p.content})
		if enc != nil {
			if cerr := enc.Close(); err == nil {
				err = cerr
			}
		}
		pw.CloseWithError(err) // nil: EOF
	}()
	return p, nil
}

func (p *Payload) Read(b []byte) (int, error) { return p.r.Read(b) }

// Close stops the producer.
func (p *Payload) Close() error {
	p.cancel()
	return p.r.CloseWithError(context.Canceled)
}

// ContentSize is the number of uncompressed bytes produced so far.
func (p *Payload) ContentSize() int64 { return p.content.Load() }

type countWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c *countWriter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n.Add(int64(n))
	return n, err
}

// Limits for untrusted zstd streams: the encoder here uses an 8 MiB window,
// but a frame header can ask for a window of up to 1 GiB, and the decoder
// allocates what the header announces (a 15 KB file made it allocate half a
// GiB).
const (
	maxZstdWindow = 64 << 20
	maxZstdMemory = 256 << 20
)

// Decompress wraps r according to compression. The returned closer frees
// decoder resources.
func Decompress(r io.Reader, compression string) (io.Reader, func(), error) {
	switch compression {
	case CompressionNone:
		return r, func() {}, nil
	case CompressionZstd:
		dec, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(maxZstdWindow), zstd.WithDecoderMaxMemory(maxZstdMemory), zstd.WithDecoderLowmem(true))
		if err != nil {
			return nil, nil, err
		}
		return dec, dec.Close, nil
	default:
		return nil, nil, fmt.Errorf("artifact: unsupported compression %q", compression)
	}
}

// DecompressFile writes the decompressed content of src to dst (created,
// sparse) and returns its size. maxBytes > 0 limits the output.
func DecompressFile(src, dst, compression string, maxBytes int64) (int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	r, done, err := Decompress(in, compression)
	if err != nil {
		return 0, err
	}
	defer done()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return 0, err
	}
	if maxBytes > 0 {
		r = io.LimitReader(r, maxBytes+1)
	}
	n, err := SparseCopy(out, r)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && maxBytes > 0 && n > maxBytes {
		err = fmt.Errorf("artifact: content larger than announced (%d MB)", maxBytes>>20)
	}
	if err != nil {
		_ = os.Remove(dst)
	}
	return n, err
}

// ExtractFile extracts a (possibly compressed) tar payload file into dst.
func ExtractFile(src, dst, compression string, lim ExtractLimits) (*agentv1.ArtifactManifest, error) {
	in, err := os.Open(src)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	r, done, err := Decompress(in, compression)
	if err != nil {
		return nil, err
	}
	defer done()
	return Extract(r, dst, lim)
}
