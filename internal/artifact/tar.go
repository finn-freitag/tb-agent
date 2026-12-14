// Package artifact implements the agent side of protocol v0.9 artifacts:
// the tar payload format (manifest.json + data/), its strict extraction
// rules, zstd compression and the Artifacts gRPC transfer client with
// retries, resumable downloads and token rejection handling.
//
// Tar payload layout (docs/PROTOCOL-v0.9.md in tb-proto):
//
//	manifest.json     first entry: protojson(ArtifactManifest), at most 1 MiB
//	data/...          the driver's files, all listed in manifest.files
package artifact

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	// ManifestName is the first entry of every tar payload.
	ManifestName = "manifest.json"
	// DataDir is the prefix of all other entries.
	DataDir = "data"
	// ManifestVersion is the ArtifactManifest.version this agent writes and reads.
	ManifestVersion = 1
	// MaxManifestSize bounds manifest.json.
	MaxManifestSize = 1 << 20
	// MaxEntries bounds the number of tar entries a reader accepts.
	MaxEntries = 100_000
	// ChunkSize is the payload size of one Upload/Download chunk.
	ChunkSize = 1 << 20
)

// Formats and compressions (ArtifactInfo.format / compression).
const (
	FormatTar   = "tar"
	FormatQcow2 = "qcow2"
	FormatRaw   = "raw"
	FormatVHDX  = "vhdx"

	CompressionNone = ""
	CompressionZstd = "zstd"
)

// ScanDir lists the regular files below dir as manifest entries ("data/..."
// paths, sorted) and the directories that must exist (also "data/...").
// Symlinks and special files are rejected: payloads may only contain
// regular files and directories.
func ScanDir(dir string) (files []*agentv1.ArtifactFile, dirs []string, total int64, err error) {
	err = filepath.WalkDir(dir, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		name := DataDir + "/" + filepath.ToSlash(rel)
		if err := checkName(name); err != nil {
			return err
		}
		info, err := de.Info()
		if err != nil {
			return err
		}
		switch {
		case info.Mode().IsDir():
			dirs = append(dirs, name)
		case info.Mode().IsRegular():
			files = append(files, &agentv1.ArtifactFile{Path: name, SizeBytes: info.Size(), Mode: uint32(info.Mode().Perm())})
			total += info.Size()
		default:
			return fmt.Errorf("artifact: %s is not a regular file or directory (%s)", rel, info.Mode().Type())
		}
		return nil
	})
	sort.Strings(dirs)
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, dirs, total, err
}

// MarshalManifest encodes a manifest as written into manifest.json.
func MarshalManifest(m *agentv1.ArtifactManifest) ([]byte, error) {
	return protojson.MarshalOptions{UseProtoNames: true, Multiline: true}.Marshal(m)
}

// UnmarshalManifest decodes manifest.json (both name styles, unknown fields ignored).
func UnmarshalManifest(b []byte) (*agentv1.ArtifactManifest, error) {
	m := &agentv1.ArtifactManifest{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(b, m); err != nil {
		return nil, fmt.Errorf("artifact: manifest: %w", err)
	}
	if m.GetVersion() != ManifestVersion {
		return nil, fmt.Errorf("artifact: unsupported manifest version %d", m.GetVersion())
	}
	return m, nil
}

// WriteTar writes the tar payload for the tree below dir: manifest.json,
// then all directories, then all regular files (sorted). progress, if not
// nil, receives the number of file bytes written so far.
func WriteTar(ctx context.Context, w io.Writer, dir string, info *agentv1.ArtifactInfo, progress func(done int64)) error {
	files, dirs, _, err := ScanDir(dir)
	if err != nil {
		return err
	}
	mb, err := MarshalManifest(&agentv1.ArtifactManifest{Version: ManifestVersion, Info: info, Files: files})
	if err != nil {
		return err
	}
	if len(mb) > MaxManifestSize {
		return fmt.Errorf("artifact: manifest too large (%d files)", len(files))
	}
	tw := tar.NewWriter(w)
	now := time.Now().Truncate(time.Second)
	hdr := func(name string, typ byte, size int64, mode int64) *tar.Header {
		return &tar.Header{Name: name, Typeflag: typ, Size: size, Mode: mode, ModTime: now, Format: tar.FormatPAX}
	}
	if err := tw.WriteHeader(hdr(ManifestName, tar.TypeReg, int64(len(mb)), 0o644)); err != nil {
		return err
	}
	if _, err := tw.Write(mb); err != nil {
		return err
	}
	for _, d := range dirs {
		if err := tw.WriteHeader(hdr(d+"/", tar.TypeDir, 0, 0o755)); err != nil {
			return err
		}
	}
	var done int64
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := writeFile(tw, hdr(f.Path, tar.TypeReg, f.SizeBytes, int64(f.Mode)), filepath.Join(dir, filepath.FromSlash(strings.TrimPrefix(f.Path, DataDir+"/"))), func(n int64) {
			if progress != nil {
				progress(done + n)
			}
		}); err != nil {
			return err
		}
		done += f.SizeBytes
	}
	return tw.Close()
}

func writeFile(tw *tar.Writer, h *tar.Header, p string, progress func(int64)) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.Size() != h.Size {
		return fmt.Errorf("artifact: %s changed size while packing", h.Name)
	}
	if err := tw.WriteHeader(h); err != nil {
		return err
	}
	buf := make([]byte, 1<<20)
	var n int64
	for n < h.Size {
		k, err := f.Read(buf[:min(int64(len(buf)), h.Size-n)])
		if k > 0 {
			if _, werr := tw.Write(buf[:k]); werr != nil {
				return werr
			}
			n += int64(k)
			progress(n)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	if n != h.Size {
		return fmt.Errorf("artifact: %s shrank while packing", h.Name)
	}
	return nil
}

// ExtractLimits bound what Extract accepts.
type ExtractLimits struct {
	// MaxEntries is the maximum number of tar entries (default MaxEntries).
	MaxEntries int
	// MaxBytes is the maximum sum of the file sizes in the manifest
	// (0 = no limit beyond the manifest itself).
	MaxBytes int64
}

// Extract reads a tar payload from r into dst (created; must not exist) and
// enforces the protocol's reader rules: manifest.json first, every other
// entry below data/, clean relative names, only regular files and
// directories, no duplicates, every file listed in the manifest with the
// same size and every listed file present, nothing after the last listed
// file, entry and size limits. All writes go through an os.Root confined
// to dst; zero blocks become holes. On error dst is removed. The caller
// moves the data/ tree into place only after it has verified the payload's
// sha256 (Extract itself does not see the transfer).
func Extract(r io.Reader, dst string, lim ExtractLimits) (*agentv1.ArtifactManifest, error) {
	if lim.MaxEntries <= 0 {
		lim.MaxEntries = MaxEntries
	}
	if err := os.Mkdir(dst, 0o700); err != nil {
		return nil, err
	}
	m, err := extract(r, dst, lim)
	if err != nil {
		_ = os.RemoveAll(dst)
		return nil, err
	}
	return m, nil
}

func extract(r io.Reader, dst string, lim ExtractLimits) (*agentv1.ArtifactManifest, error) {
	root, err := os.OpenRoot(dst)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	tr := tar.NewReader(r)

	h, err := tr.Next()
	if err != nil {
		return nil, fmt.Errorf("artifact: tar: %w", err)
	}
	if h.Name != ManifestName || !isRegular(h.Typeflag) || h.Size > MaxManifestSize || h.Size < 0 {
		return nil, fmt.Errorf("artifact: first entry must be %s (got %q)", ManifestName, h.Name)
	}
	mb, err := io.ReadAll(io.LimitReader(tr, MaxManifestSize+1))
	if err != nil {
		return nil, err
	}
	m, err := UnmarshalManifest(mb)
	if err != nil {
		return nil, err
	}
	want := map[string]*agentv1.ArtifactFile{}
	var sum int64
	for _, f := range m.GetFiles() {
		if err := checkName(f.GetPath()); err != nil {
			return nil, err
		}
		if !strings.HasPrefix(f.GetPath(), DataDir+"/") {
			return nil, fmt.Errorf("artifact: manifest lists %q outside %s/", f.GetPath(), DataDir)
		}
		if _, dup := want[f.GetPath()]; dup {
			return nil, fmt.Errorf("artifact: manifest lists %q twice", f.GetPath())
		}
		if f.GetSizeBytes() < 0 {
			return nil, fmt.Errorf("artifact: negative size for %q", f.GetPath())
		}
		want[f.GetPath()] = f
		sum += f.GetSizeBytes()
	}
	if len(want) > lim.MaxEntries {
		return nil, fmt.Errorf("artifact: too many files (%d)", len(want))
	}
	if lim.MaxBytes > 0 && sum > lim.MaxBytes {
		return nil, fmt.Errorf("artifact: content (%d MB) exceeds the available space (%d MB)", sum>>20, lim.MaxBytes>>20)
	}

	seen := map[string]bool{ManifestName: true}
	entries, remaining := 1, len(want)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("artifact: tar: %w", err)
		}
		if remaining == 0 {
			return nil, fmt.Errorf("artifact: unexpected entry %q after the last listed file", h.Name)
		}
		entries++
		if entries > lim.MaxEntries {
			return nil, errors.New("artifact: too many tar entries")
		}
		name := h.Name
		isDir := h.Typeflag == tar.TypeDir
		if isDir {
			name = strings.TrimSuffix(name, "/")
		}
		if err := checkName(name); err != nil {
			return nil, err
		}
		if name != DataDir && !strings.HasPrefix(name, DataDir+"/") {
			return nil, fmt.Errorf("artifact: entry %q outside %s/", name, DataDir)
		}
		if seen[name] {
			return nil, fmt.Errorf("artifact: duplicate entry %q", name)
		}
		seen[name] = true
		local := filepath.FromSlash(name)
		switch {
		case isDir:
			if err := root.MkdirAll(local, 0o700); err != nil {
				return nil, err
			}
		case isRegular(h.Typeflag):
			f, ok := want[name]
			if !ok {
				return nil, fmt.Errorf("artifact: %q is not listed in the manifest", name)
			}
			if h.Size != f.GetSizeBytes() {
				return nil, fmt.Errorf("artifact: %q has %d bytes, manifest says %d", name, h.Size, f.GetSizeBytes())
			}
			if dir := path.Dir(name); dir != "." {
				if err := root.MkdirAll(filepath.FromSlash(dir), 0o700); err != nil {
					return nil, err
				}
			}
			mode := os.FileMode(h.Mode) & 0o777 // no setuid/setgid/sticky
			if mode == 0 {
				mode = 0o644
			}
			out, err := root.OpenFile(local, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode&0o700|0o600)
			if err != nil {
				return nil, err
			}
			n, err := SparseCopy(out, io.LimitReader(tr, h.Size))
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return nil, fmt.Errorf("artifact: extract %s: %w", name, err)
			}
			if n != h.Size {
				return nil, fmt.Errorf("artifact: %s truncated", name)
			}
			if err := root.Chmod(local, mode); err != nil {
				return nil, err
			}
			remaining--
		default:
			return nil, fmt.Errorf("artifact: %q has unsupported type %q (only files and directories are allowed)", name, string(h.Typeflag))
		}
	}
	if remaining != 0 {
		for p := range want {
			if !seen[p] {
				return nil, fmt.Errorf("artifact: listed file %q missing in the payload", p)
			}
		}
	}
	// A payload without any data/ entry still yields an (empty) data dir.
	if err := root.MkdirAll(DataDir, 0o700); err != nil {
		return nil, err
	}
	return m, nil
}

func isRegular(t byte) bool { return t == tar.TypeReg || t == '\x00' }

// checkName enforces the protocol's name rules.
func checkName(name string) error {
	bad := func(why string) error { return fmt.Errorf("artifact: invalid entry name %q: %s", name, why) }
	switch {
	case name == "":
		return bad("empty")
	case len(name) > 4096:
		return bad("too long")
	case strings.HasPrefix(name, "/"):
		return bad("absolute")
	case strings.ContainsAny(name, "\\\x00"):
		return bad("backslash or NUL")
	case path.Clean(name) != name:
		return bad("not clean")
	}
	for _, el := range strings.Split(name, "/") {
		switch {
		case el == "" || el == "." || el == "..":
			return bad("empty, . or .. element")
		case len(el) > 255:
			return bad("element too long")
		}
	}
	return nil
}

// SparseCopy copies r to f, skipping all-zero blocks so they become holes,
// and sets the file size at the end. Returns the number of bytes read.
func SparseCopy(f *os.File, r io.Reader) (int64, error) {
	const block = 64 << 10
	buf := make([]byte, 1<<20)
	var off int64
	for {
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			for i := 0; i < n; i += block {
				b := buf[i:min(i+block, n)]
				if !isZero(b) {
					if _, werr := f.WriteAt(b, off+int64(i)); werr != nil {
						return off, werr
					}
				}
			}
			off += int64(n)
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return off, err
		}
	}
	return off, f.Truncate(off)
}

var zeroBlock = make([]byte, 64<<10)

func isZero(b []byte) bool { return bytes.Equal(b, zeroBlock[:len(b)]) }
