// Package qimg inspects and converts disk images that do not come from the
// node's own, trusted tooling (downloaded images, backups from artifacts,
// guest disks).
//
// A qcow2 file can name a backing file or an external data file by path;
// opened as root on the node, QEMU would read (and a libvirt domain would
// even chown) whatever host file that path points to. Likewise, a guest can
// write a qcow2 header into its own raw disk, so raw disks must always be
// handled with an explicit "-f raw". Everything that touches such files goes
// through this package: images are checked with an own header parser and
// (when qemu-img is installed) cross-checked with
// `qemu-img info -f <format> --output=json`, and every qemu-img call names
// its formats explicitly.
package qimg

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
)

// Binary is the qemu-img executable (replaced in tests).
var Binary = "qemu-img"

// Available reports whether qemu-img is installed.
func Available() bool {
	_, err := exec.LookPath(Binary)
	return err == nil
}

// Info describes an image.
type Info struct {
	Format      string // "qcow2" or "raw"
	VirtualSize uint64
	// Backing is the backing file named in the header ("" if none) and
	// BackingFormat the format given for it.
	Backing, BackingFormat string
	// DataFile is the external data file named by the image ("" if none).
	DataFile string
	// ExternalData is set when the image uses an external data file (even
	// if the name could not be read).
	ExternalData bool
}

// Standalone reports whether the image refers to no other file.
func (i *Info) Standalone() bool {
	return i.Backing == "" && i.DataFile == "" && !i.ExternalData
}

const (
	qcowMagic        = "QFI\xfb"
	extDataFileName  = 0x44415441
	incompatDataFile = 1 << 2
	maxHeader        = 1 << 16
)

// ParseQcow2 reads the header of a qcow2 file (up to size bytes long).
// It returns nil, nil if r does not start with the qcow2 magic.
func ParseQcow2(r io.ReaderAt, size int64) (*Info, error) {
	n := int64(maxHeader)
	if size < n {
		n = size
	}
	buf := make([]byte, n)
	if _, err := r.ReadAt(buf, 0); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(buf) < 4 || string(buf[:4]) != qcowMagic {
		return nil, nil
	}
	if len(buf) < 72 {
		return nil, errors.New("truncated qcow2 header")
	}
	be := binary.BigEndian
	version := be.Uint32(buf[4:8])
	if version != 2 && version != 3 {
		return nil, fmt.Errorf("unsupported qcow version %d", version)
	}
	info := &Info{Format: "qcow2", VirtualSize: be.Uint64(buf[24:32])}
	bOff, bSize := be.Uint64(buf[8:16]), be.Uint32(buf[16:20])
	if bOff != 0 || bSize != 0 {
		info.Backing = "?"
		if bSize <= 1023 && bOff < uint64(len(buf)) && bOff+uint64(bSize) <= uint64(len(buf)) {
			info.Backing = string(buf[bOff : bOff+uint64(bSize)])
		}
		if info.Backing == "" {
			info.Backing = "?"
		}
	}
	hdrLen := uint64(72)
	if version == 3 {
		if len(buf) < 104 {
			return nil, errors.New("truncated qcow2 header")
		}
		if be.Uint64(buf[72:80])&incompatDataFile != 0 {
			info.ExternalData = true
		}
		hdrLen = uint64(be.Uint32(buf[100:104]))
		if hdrLen < 104 {
			return nil, errors.New("invalid qcow2 header length")
		}
	}
	// Header extensions: type, length, data padded to 8 bytes.
	for off := hdrLen; off+8 <= uint64(len(buf)); {
		typ, l := be.Uint32(buf[off:off+4]), uint64(be.Uint32(buf[off+4:off+8]))
		if typ == 0 {
			break
		}
		off += 8
		if typ == extDataFileName {
			info.ExternalData = true
			if off+l <= uint64(len(buf)) {
				info.DataFile = string(buf[off : off+l])
			}
			if info.DataFile == "" {
				info.DataFile = "?"
			}
		}
		off += (l + 7) &^ 7
	}
	return info, nil
}

// Probe detects an image's format from its header: "qcow2" (with the
// virtual size and backing references) or "raw". Use it only to decide how
// to treat a downloaded image; never to decide how a guest-written disk is
// read.
func Probe(path string) (*Info, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	info, err := ParseQcow2(f, fi.Size())
	if err != nil {
		return nil, err
	}
	if info == nil {
		info = &Info{Format: "raw", VirtualSize: uint64(fi.Size())}
	}
	return info, nil
}

// Check inspects path as an image of the given format ("qcow2" or "raw")
// and refuses images that reference other files. For qcow2 the header is
// parsed here and, when qemu-img is installed, cross-checked with
// `qemu-img info -f qcow2 --output=json`.
func Check(ctx context.Context, path, format string) (*Info, error) {
	info, err := Inspect(ctx, path, format)
	if err != nil {
		return nil, err
	}
	if !info.Standalone() {
		return nil, refusal(info)
	}
	return info, nil
}

// CheckOverlay is like Check for an overlay that is allowed to have exactly
// the backing file wantBacking.
func CheckOverlay(ctx context.Context, path, wantBacking string) (*Info, error) {
	info, err := Inspect(ctx, path, "qcow2")
	if err != nil {
		return nil, err
	}
	if info.DataFile != "" || info.ExternalData || info.Backing != wantBacking {
		return nil, refusal(info)
	}
	return info, nil
}

func refusal(i *Info) error {
	switch {
	case i.Backing != "":
		return fmt.Errorf("the disk image refers to a backing file (%q); only self-contained images are accepted", i.Backing)
	default:
		return errors.New("the disk image uses an external data file; only self-contained images are accepted")
	}
}

// Inspect reads the header of path, which must be an image of the given
// format, and returns what it refers to.
func Inspect(ctx context.Context, path, format string) (*Info, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	hdr, err := ParseQcow2(f, fi.Size())
	f.Close()
	if err != nil {
		return nil, err
	}
	switch format {
	case "raw":
		// Contents of a raw image are opaque; a qcow2 header in it is just
		// data as long as every consumer passes -f raw.
		return &Info{Format: "raw", VirtualSize: uint64(fi.Size())}, nil
	case "qcow2":
		if hdr == nil {
			return nil, errors.New("not a qcow2 image")
		}
	default:
		return nil, fmt.Errorf("unsupported image format %q", format)
	}
	if !hdr.Standalone() {
		// Never hand a file with references to qemu-img.
		return hdr, nil
	}
	if !Available() {
		return hdr, nil
	}
	q, err := qemuInfo(ctx, path, format)
	if err != nil {
		return nil, err
	}
	if q.Format != format {
		return nil, fmt.Errorf("qemu-img reports format %q, expected %q", q.Format, format)
	}
	if q.Backing != "" || q.FullBacking != "" {
		hdr.Backing = q.Backing + q.FullBacking
	}
	if q.Specific.Data.DataFile != "" {
		hdr.DataFile = q.Specific.Data.DataFile
	}
	if q.VirtualSize != 0 {
		hdr.VirtualSize = q.VirtualSize
	}
	return hdr, nil
}

type qemuInfoOut struct {
	Format      string `json:"format"`
	VirtualSize uint64 `json:"virtual-size"`
	Backing     string `json:"backing-filename"`
	FullBacking string `json:"full-backing-filename"`
	Specific    struct {
		Data struct {
			DataFile string `json:"data-file"`
		} `json:"data"`
	} `json:"format-specific"`
}

func qemuInfo(ctx context.Context, path, format string) (*qemuInfoOut, error) {
	out, err := exec.CommandContext(ctx, Binary, "info", "-f", format, "--output=json", path).Output()
	if err != nil {
		return nil, fmt.Errorf("qemu-img info: %w", err)
	}
	var q qemuInfoOut
	if err := json.Unmarshal(out, &q); err != nil {
		return nil, fmt.Errorf("qemu-img info: %w", err)
	}
	return &q, nil
}

// VirtualSize returns the virtual size of an image of the given format as
// reported by qemu-img info -f.
func VirtualSize(ctx context.Context, path, format string) (uint64, error) {
	q, err := qemuInfo(ctx, path, format)
	if err != nil {
		return 0, err
	}
	return q.VirtualSize, nil
}

// Convert runs `qemu-img convert -f srcFmt -O dstFmt src dst`.
func Convert(ctx context.Context, srcFmt, dstFmt, src, dst string) error {
	return run(ctx, "convert", "-f", srcFmt, "-O", dstFmt, src, dst)
}

// Resize runs `qemu-img resize -f format -q path <gb>G`.
func Resize(ctx context.Context, format, path string, gb int64) error {
	return run(ctx, "resize", "-f", format, "-q", path, strconv.FormatInt(gb, 10)+"G")
}

func run(ctx context.Context, args ...string) error {
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, Binary, args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("qemu-img %s: %w: %s", args[0], err, bytes.TrimSpace(out.Bytes()))
	}
	return nil
}
