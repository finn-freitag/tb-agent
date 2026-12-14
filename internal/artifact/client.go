package artifact

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// Conn returns the Artifacts client on the node's mTLS connection to the
// dashboard (the agent core keeps one connection and hands it out).
type Conn func(ctx context.Context) (agentv1.ArtifactsClient, error)

// ErrTokenRejected: the dashboard answered UNAUTHENTICATED. The transfer is
// not failed but on hold until the spec carries a different token.
var ErrTokenRejected = errors.New("artifact: token rejected by the dashboard")

// Error is a permanent transfer failure (the item fails).
type Error struct {
	Code codes.Code
	Msg  string
}

func (e *Error) Error() string {
	return fmt.Sprintf("artifact transfer failed (%s): %s", e.Code, e.Msg)
}

// Client moves artifacts with retries according to the protocol's status
// code table. The zero value is not usable; create it with NewClient.
type Client struct {
	conn Conn
	log  *slog.Logger
	// MinBackoff / MaxBackoff / MaxAttempts control retries of transient
	// errors (UNAVAILABLE, DEADLINE_EXCEEDED, ABORTED, INTERNAL, UNKNOWN,
	// connection errors): exponential from MinBackoff up to MaxBackoff, at
	// most MaxAttempts attempts without progress.
	MinBackoff, MaxBackoff time.Duration
	MaxAttempts            int
}

// NewClient creates a client.
func NewClient(conn Conn, log *slog.Logger) *Client {
	if log == nil {
		log = slog.Default()
	}
	return &Client{conn: conn, log: log, MinBackoff: 5 * time.Second, MaxBackoff: 5 * time.Minute, MaxAttempts: 8}
}

// classify maps an error to: nil (ok), ErrTokenRejected, *Error (permanent),
// or a transient error (returned as is).
func classify(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return err
	}
	s, ok := status.FromError(err)
	if !ok {
		return err // I/O or connection error: transient
	}
	switch s.Code() {
	case codes.OK:
		return nil
	case codes.Unauthenticated:
		return ErrTokenRejected
	case codes.Unavailable, codes.DeadlineExceeded, codes.Aborted, codes.Internal, codes.Unknown:
		return err
	case codes.Canceled:
		return context.Canceled
	default:
		return &Error{Code: s.Code(), Msg: s.Message()}
	}
}

func permanent(err error) bool {
	var e *Error
	return errors.As(err, &e) || errors.Is(err, ErrTokenRejected) || errors.Is(err, context.Canceled)
}

func (c *Client) backoff(ctx context.Context, attempt int) error {
	d := c.MinBackoff << min(attempt, 16)
	if d > c.MaxBackoff || d <= 0 {
		d = c.MaxBackoff
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// UploadRequest describes one upload.
type UploadRequest struct {
	ArtifactID string
	// Token returns the current upload token; it is read at every attempt,
	// so a refreshed token is used for the next attempt.
	Token func() string
	Info  *agentv1.ArtifactInfo
	// SizeBytes is the payload size if known in advance (0 = unknown).
	SizeBytes int64
	// Open starts the payload of one attempt (uploads restart at byte 0).
	Open func(ctx context.Context) (io.ReadCloser, error)
	// ContentSize returns the uncompressed size after the payload ended
	// (nil = same as the payload size).
	ContentSize func(io.ReadCloser) int64
	// Progress receives the payload bytes sent in the current attempt.
	Progress func(done int64)
}

// UploadResult is the uploaded payload as computed by the agent.
type UploadResult struct {
	SizeBytes   int64
	SHA256      string
	ContentSize int64
	// AlreadyExisted: the dashboard answered ALREADY_EXISTS (an earlier
	// attempt completed but its response was lost).
	AlreadyExisted bool
}

// Upload uploads an artifact, retrying transient failures from the start.
// It returns ErrTokenRejected (on hold), an *Error (failed) or the context
// error.
func (c *Client) Upload(ctx context.Context, req UploadRequest) (*UploadResult, error) {
	for attempt := 0; ; attempt++ {
		res, err := c.uploadOnce(ctx, req)
		err = classify(err)
		if err == nil {
			return res, nil
		}
		var pe *Error
		if errors.As(err, &pe) && pe.Code == codes.AlreadyExists {
			if res == nil {
				res = &UploadResult{}
			}
			res.AlreadyExisted = true
			return res, nil
		}
		if permanent(err) || ctx.Err() != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		if attempt+1 >= c.MaxAttempts {
			return nil, fmt.Errorf("artifact: upload failed after %d attempts: %w", attempt+1, err)
		}
		c.log.Warn("artifact upload interrupted, retrying", "artifact", req.ArtifactID, "attempt", attempt+1, "err", err)
		if err := c.backoff(ctx, attempt); err != nil {
			return nil, err
		}
	}
}

func (c *Client) uploadOnce(ctx context.Context, req UploadRequest) (res *UploadResult, err error) {
	cl, err := c.conn(ctx)
	if err != nil {
		return nil, err
	}
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	payload, err := req.Open(actx)
	if err != nil {
		return nil, &Error{Code: codes.Internal, Msg: "prepare payload: " + err.Error()}
	}
	defer payload.Close()
	stream, err := cl.Upload(actx)
	if err != nil {
		return nil, err
	}
	// Send errors (io.EOF) mean the server ended the call: its status
	// comes from CloseAndRecv.
	finish := func(sendErr error) error {
		if _, err := stream.CloseAndRecv(); err != nil {
			return err
		}
		return sendErr
	}
	if err := stream.Send(&agentv1.UploadRequest{Msg: &agentv1.UploadRequest_Header{Header: &agentv1.UploadHeader{
		ArtifactId: req.ArtifactID, Token: req.Token(), Info: req.Info, SizeBytes: req.SizeBytes,
	}}}); err != nil {
		return nil, finish(err)
	}
	h := sha256.New()
	var n int64
	buf := make([]byte, ChunkSize)
	for {
		k, rerr := io.ReadFull(payload, buf)
		if k > 0 {
			h.Write(buf[:k])
			n += int64(k)
			if err := stream.Send(&agentv1.UploadRequest{Msg: &agentv1.UploadRequest_Chunk{Chunk: buf[:k]}}); err != nil {
				return nil, finish(err)
			}
			if req.Progress != nil {
				req.Progress(n)
			}
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			break
		}
		if rerr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, &Error{Code: codes.Internal, Msg: "read payload: " + rerr.Error()}
		}
	}
	if req.SizeBytes > 0 && n != req.SizeBytes {
		return nil, &Error{Code: codes.Internal, Msg: fmt.Sprintf("payload has %d bytes, announced %d", n, req.SizeBytes)}
	}
	content := n
	if req.ContentSize != nil {
		content = req.ContentSize(payload)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	res = &UploadResult{SizeBytes: n, SHA256: sum, ContentSize: content}
	if err := stream.Send(&agentv1.UploadRequest{Msg: &agentv1.UploadRequest_Trailer{Trailer: &agentv1.UploadTrailer{
		SizeBytes: n, Sha256: sum, ContentSizeBytes: content,
	}}}); err != nil {
		return res, finish(err)
	}
	resp, err := stream.CloseAndRecv()
	if err != nil {
		return res, err
	}
	if resp.GetSha256() != "" && !strings.EqualFold(resp.GetSha256(), sum) || resp.GetSizeBytes() != 0 && resp.GetSizeBytes() != n {
		return nil, &Error{Code: codes.DataLoss, Msg: "dashboard confirmed a different payload"}
	}
	return res, nil
}

// DownloadRequest describes one download into a local file.
type DownloadRequest struct {
	ArtifactID string
	Token      func() string
	// Path receives the payload. A partial file from an earlier attempt
	// (also before an agent restart) is resumed when Path+".json" says it
	// belongs to the same artifact payload.
	Path string
	// ExpectSHA256 (ImageSpec.sha256) must equal the header's sha256.
	ExpectSHA256 string
	// Check validates the header before payload bytes are written (kind,
	// driver, arch, free space, ...). An error aborts the download as a
	// permanent failure.
	Check    func(*agentv1.DownloadHeader) error
	Progress func(done, total int64)
}

// partState is persisted next to a partial download (mode 0600; no token).
type partState struct {
	ArtifactID  string          `json:"artifact_id"`
	SizeBytes   int64           `json:"size_bytes"`
	SHA256      string          `json:"sha256"`
	ContentSize int64           `json:"content_size_bytes"`
	Info        json.RawMessage `json:"info,omitempty"`
}

// Download fetches an artifact payload into req.Path and verifies size and
// sha256. On success it returns the header (offset 0). On a permanent
// failure the partial file is removed; on ErrTokenRejected or context
// cancellation it is kept for resuming.
func (c *Client) Download(ctx context.Context, req DownloadRequest) (*agentv1.DownloadHeader, error) {
	restarted := false
	for attempt := 0; ; attempt++ {
		h, progressed, err := c.downloadOnce(ctx, req)
		err = classify(err)
		if err == nil {
			return h, nil
		}
		var pe *Error
		if errors.As(err, &pe) && pe.Code == codes.OutOfRange && !restarted {
			// Our offset is beyond the payload: start over once.
			restarted = true
			removePart(req.Path)
			continue
		}
		if permanent(err) || ctx.Err() != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if !errors.Is(err, ErrTokenRejected) {
				removePart(req.Path)
			}
			return nil, err
		}
		if progressed {
			attempt = 0
		}
		if attempt+1 >= c.MaxAttempts {
			return nil, fmt.Errorf("artifact: download failed after %d attempts: %w", attempt+1, err)
		}
		c.log.Warn("artifact download interrupted, resuming", "artifact", req.ArtifactID, "attempt", attempt+1, "err", err)
		if err := c.backoff(ctx, attempt); err != nil {
			return nil, err
		}
	}
}

func removePart(p string) {
	_ = os.Remove(p)
	_ = os.Remove(p + ".json")
}

func readPartState(p string) *partState {
	b, err := os.ReadFile(p + ".json")
	if err != nil {
		return nil
	}
	var st partState
	if json.Unmarshal(b, &st) != nil {
		return nil
	}
	return &st
}

func writePartState(p string, h *agentv1.DownloadHeader) error {
	info, _ := protojson.Marshal(h.GetInfo())
	b, err := json.Marshal(partState{ArtifactID: h.GetArtifactId(), SizeBytes: h.GetSizeBytes(), SHA256: h.GetSha256(), ContentSize: h.GetContentSizeBytes(), Info: info})
	if err != nil {
		return err
	}
	tmp := p + ".json.tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p+".json")
}

func (c *Client) downloadOnce(ctx context.Context, req DownloadRequest) (*agentv1.DownloadHeader, bool, error) {
	// Resume state: bytes we have, hashed.
	var offset int64
	hsh := sha256.New()
	st := readPartState(req.Path)
	if st != nil && st.ArtifactID == req.ArtifactID {
		if fi, err := os.Stat(req.Path); err == nil && fi.Size() <= st.SizeBytes {
			if err := hashFile(hsh, req.Path); err == nil {
				offset = fi.Size()
			}
		}
	}
	if offset == 0 {
		removePart(req.Path)
		hsh.Reset()
		st = nil
	}
	cl, err := c.conn(ctx)
	if err != nil {
		return nil, false, err
	}
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := cl.Download(dctx, &agentv1.DownloadRequest{ArtifactId: req.ArtifactID, Token: req.Token(), Offset: offset})
	if err != nil {
		return nil, false, err
	}
	first, err := stream.Recv()
	if err != nil {
		return nil, false, err
	}
	h := first.GetHeader()
	if h == nil {
		return nil, false, &Error{Code: codes.InvalidArgument, Msg: "download did not start with a header"}
	}
	if h.GetOffset() != offset || h.GetSizeBytes() < 0 || offset > h.GetSizeBytes() {
		return nil, false, &Error{Code: codes.InvalidArgument, Msg: fmt.Sprintf("header offset %d, requested %d", h.GetOffset(), offset)}
	}
	if st != nil && (st.SizeBytes != h.GetSizeBytes() || !strings.EqualFold(st.SHA256, h.GetSha256())) {
		// The partial file belongs to a different payload: start over.
		removePart(req.Path)
		return nil, false, status.Error(codes.Aborted, "partial download does not match the artifact; restarting")
	}
	if req.ExpectSHA256 != "" && !strings.EqualFold(strings.TrimPrefix(req.ExpectSHA256, "sha256:"), h.GetSha256()) {
		return nil, false, &Error{Code: codes.DataLoss, Msg: fmt.Sprintf("artifact sha256 %s does not match the expected %s", h.GetSha256(), req.ExpectSHA256)}
	}
	if req.Check != nil {
		hc := proto.Clone(h).(*agentv1.DownloadHeader)
		hc.Offset = 0
		if err := req.Check(hc); err != nil {
			return nil, false, &Error{Code: codes.FailedPrecondition, Msg: err.Error()}
		}
	}
	if st == nil {
		if err := writePartState(req.Path, h); err != nil {
			return nil, false, err
		}
	}
	f, err := os.OpenFile(req.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	done := offset
	progressed := false
	for {
		m, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			_ = f.Sync()
			return nil, progressed, err
		}
		chunk := m.GetChunk()
		if m.GetHeader() != nil || len(chunk) > ChunkSize {
			return nil, progressed, &Error{Code: codes.InvalidArgument, Msg: "malformed download stream"}
		}
		if done+int64(len(chunk)) > h.GetSizeBytes() {
			return nil, progressed, &Error{Code: codes.DataLoss, Msg: "download longer than announced"}
		}
		if _, err := f.Write(chunk); err != nil {
			return nil, progressed, &Error{Code: codes.ResourceExhausted, Msg: "write: " + err.Error()}
		}
		hsh.Write(chunk)
		done += int64(len(chunk))
		progressed = progressed || len(chunk) > 0
		if req.Progress != nil {
			req.Progress(done, h.GetSizeBytes())
		}
	}
	if err := f.Sync(); err != nil {
		return nil, progressed, err
	}
	if done != h.GetSizeBytes() {
		return nil, progressed, status.Errorf(codes.Unavailable, "download ended early (%d of %d bytes)", done, h.GetSizeBytes())
	}
	if got := hex.EncodeToString(hsh.Sum(nil)); !strings.EqualFold(got, h.GetSha256()) {
		removePart(req.Path)
		return nil, progressed, &Error{Code: codes.DataLoss, Msg: fmt.Sprintf("sha256 mismatch: got %s, want %s", got, h.GetSha256())}
	}
	_ = os.Remove(req.Path + ".json")
	out := proto.Clone(h).(*agentv1.DownloadHeader)
	out.Offset = 0
	return out, progressed, nil
}

func hashFile(h hash.Hash, p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(h, f)
	return err
}

// TokenHash identifies a token without keeping it (for "has the token
// changed since it was rejected" checks).
func TokenHash(tok string) string {
	s := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(s[:8])
}
