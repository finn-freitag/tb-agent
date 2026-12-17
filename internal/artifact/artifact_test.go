package artifact_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"google.golang.org/grpc/codes"

	"github.com/finn-freitag/tb-agent/internal/artifact"
	"github.com/finn-freitag/tb-agent/internal/artifact/artifacttest"
)

func writeTree(t *testing.T, files map[string]string) string {
	dir := t.TempDir()
	for p, c := range files {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestTarRoundTrip(t *testing.T) {
	big := strings.Repeat("\x00", 3<<20) + "tail" // sparse-able
	src := writeTree(t, map[string]string{"disk.qcow2": "QFI\xfbdata", "tpm/tpm2/tpm2-00.permall": "tpm", "big.img": big})
	if err := os.Mkdir(filepath.Join(src, "empty"), 0o700); err != nil {
		t.Fatal(err)
	}
	info := &agentv1.ArtifactInfo{Kind: agentv1.ArtifactKind_ARTIFACT_KIND_BACKUP, Driver: "libvirt", Format: "tar"}
	for _, comp := range []string{"", "zstd"} {
		var buf bytes.Buffer
		p, err := artifact.NewPayload(context.Background(), comp, func(ctx context.Context, w io.Writer) error {
			return artifact.WriteTar(ctx, w, src, info, nil)
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(&buf, p); err != nil {
			t.Fatal(err)
		}
		if comp == "zstd" && buf.Len() > 1<<20 {
			t.Errorf("zstd payload not compressed: %d bytes", buf.Len())
		}
		r, done, err := artifact.Decompress(&buf, comp)
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(t.TempDir(), "x")
		m, err := artifact.Extract(r, dst, artifact.ExtractLimits{})
		done()
		if err != nil {
			t.Fatal(err)
		}
		if m.GetInfo().GetDriver() != "libvirt" || len(m.GetFiles()) != 3 {
			t.Fatalf("manifest %v", m)
		}
		got, _ := os.ReadFile(filepath.Join(dst, "data", "big.img"))
		if string(got) != big {
			t.Fatal("big.img content differs")
		}
		if fi, err := os.Stat(filepath.Join(dst, "data", "empty")); err != nil || !fi.IsDir() {
			t.Fatal("empty dir missing")
		}
		if fi, _ := os.Stat(filepath.Join(dst, "data", "disk.qcow2")); fi.Mode().Perm() != 0o640 {
			t.Fatalf("mode %v", fi.Mode())
		}
		if p.ContentSize() == 0 {
			t.Fatal("content size not counted")
		}
	}
}

func TestScanRejectsSymlinks(t *testing.T) {
	src := writeTree(t, map[string]string{"a": "x"})
	if err := os.Symlink("a", filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := artifact.ScanDir(src); err == nil {
		t.Fatal("symlink accepted")
	}
}

type entry struct {
	name string
	typ  byte
	body string
	link string
	mode int64
}

func mkTar(t *testing.T, manifest string, entries ...entry) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if manifest != "" {
		tw.WriteHeader(&tar.Header{Name: "manifest.json", Typeflag: tar.TypeReg, Size: int64(len(manifest)), Mode: 0o644})
		tw.Write([]byte(manifest))
	}
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Size: int64(len(e.body)), Mode: e.mode, Linkname: e.link}
		if e.typ != tar.TypeReg {
			h.Size = 0
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	return buf.Bytes()
}

func manifest(files ...string) string {
	var parts []string
	for i := 0; i+1 < len(files); i += 2 {
		parts = append(parts, `{"path":"`+files[i]+`","size_bytes":"`+files[i+1]+`"}`)
	}
	return `{"version":1,"info":{"kind":"ARTIFACT_KIND_BACKUP"},"files":[` + strings.Join(parts, ",") + `]}`
}

func TestExtractRules(t *testing.T) {
	ok := manifest("data/a", "1")
	cases := []struct {
		name string
		tar  []byte
		lim  artifact.ExtractLimits
	}{
		{name: "no manifest first", tar: mkTar(t, "", entry{name: "data/a", typ: tar.TypeReg, body: "x"})},
		{name: "bad manifest version", tar: mkTar(t, `{"version":2}`)},
		{name: "absolute", tar: mkTar(t, ok, entry{name: "/data/a", typ: tar.TypeReg, body: "x"})},
		{name: "dotdot", tar: mkTar(t, manifest("data/../a", "1"), entry{name: "data/../a", typ: tar.TypeReg, body: "x"})},
		{name: "dot element", tar: mkTar(t, ok, entry{name: "data/./a", typ: tar.TypeReg, body: "x"})},
		{name: "outside data", tar: mkTar(t, manifest("other", "1"), entry{name: "other", typ: tar.TypeReg, body: "x"})},
		{name: "backslash", tar: mkTar(t, ok, entry{name: "data\\a", typ: tar.TypeReg, body: "x"})},
		{name: "symlink", tar: mkTar(t, ok, entry{name: "data/l", typ: tar.TypeSymlink, link: "/etc/passwd"}, entry{name: "data/a", typ: tar.TypeReg, body: "x"})},
		{name: "hardlink", tar: mkTar(t, ok, entry{name: "data/l", typ: tar.TypeLink, link: "data/a"}, entry{name: "data/a", typ: tar.TypeReg, body: "x"})},
		{name: "device", tar: mkTar(t, ok, entry{name: "data/dev", typ: tar.TypeChar}, entry{name: "data/a", typ: tar.TypeReg, body: "x"})},
		{name: "fifo", tar: mkTar(t, ok, entry{name: "data/p", typ: tar.TypeFifo}, entry{name: "data/a", typ: tar.TypeReg, body: "x"})},
		{name: "unlisted file", tar: mkTar(t, ok, entry{name: "data/b", typ: tar.TypeReg, body: "x"}, entry{name: "data/a", typ: tar.TypeReg, body: "x"})},
		{name: "size mismatch", tar: mkTar(t, ok, entry{name: "data/a", typ: tar.TypeReg, body: "xy"})},
		{name: "missing listed", tar: mkTar(t, manifest("data/a", "1", "data/b", "1"), entry{name: "data/a", typ: tar.TypeReg, body: "x"})},
		{name: "duplicate", tar: mkTar(t, manifest("data/a", "1", "data/b", "1"), entry{name: "data/a", typ: tar.TypeReg, body: "x"}, entry{name: "data/a", typ: tar.TypeReg, body: "x"})},
		{name: "trailing entry", tar: mkTar(t, ok, entry{name: "data/a", typ: tar.TypeReg, body: "x"}, entry{name: "data/d/", typ: tar.TypeDir})},
		{name: "size limit", tar: mkTar(t, ok, entry{name: "data/a", typ: tar.TypeReg, body: "x"}), lim: artifact.ExtractLimits{MaxBytes: 0, MaxEntries: 1}},
		{name: "too big", tar: mkTar(t, manifest("data/a", "5000"), entry{name: "data/a", typ: tar.TypeReg, body: strings.Repeat("x", 5000)}), lim: artifact.ExtractLimits{MaxBytes: 4000}},
	}
	for _, c := range cases {
		dst := filepath.Join(t.TempDir(), "x")
		if _, err := artifact.Extract(bytes.NewReader(c.tar), dst, c.lim); err == nil {
			t.Errorf("%s: accepted", c.name)
		} else if _, serr := os.Stat(dst); serr == nil {
			t.Errorf("%s: dst left behind", c.name)
		}
	}
	// Valid: setuid is dropped, directories may come first.
	dst := filepath.Join(t.TempDir(), "x")
	tb := mkTar(t, ok, entry{name: "data/", typ: tar.TypeDir}, entry{name: "data/a", typ: tar.TypeReg, body: "x", mode: 0o4755})
	if _, err := artifact.Extract(bytes.NewReader(tb), dst, artifact.ExtractLimits{}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(dst, "data", "a")); fi.Mode()&os.ModeSetuid != 0 || fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func fastClient(conn artifact.Conn) *artifact.Client {
	c := artifact.NewClient(conn, nil)
	c.MinBackoff, c.MaxBackoff = time.Millisecond, 5*time.Millisecond
	return c
}

func payloadOf(data []byte) func(context.Context) (io.ReadCloser, error) {
	return func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
}

func TestUploadDownload(t *testing.T) {
	srv := artifacttest.New()
	cl := fastClient(srv.Start(t))
	ctx := context.Background()
	data := make([]byte, 3<<20+123)
	rand.Read(data)
	tok := "up-1"
	req := artifact.UploadRequest{ArtifactID: "a1", Token: func() string { return tok }, Info: &agentv1.ArtifactInfo{Driver: "x"}, Open: payloadOf(data)}

	// Rejected token: on hold.
	if _, err := cl.Upload(ctx, req); !errors.Is(err, artifact.ErrTokenRejected) {
		t.Fatalf("want token rejected, got %v", err)
	}
	srv.Allow("a1", "up", "up-1")
	// Transient failure is retried.
	srv.Fail(artifacttest.Failure{Code: codes.Unavailable})
	res, err := cl.Upload(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if res.SizeBytes != int64(len(data)) || srv.Get("a1") == nil || srv.Get("a1").SHA256 != res.SHA256 {
		t.Fatalf("upload result %+v", res)
	}
	// Second upload: ALREADY_EXISTS counts as success.
	if res, err := cl.Upload(ctx, req); err != nil || !res.AlreadyExisted {
		t.Fatalf("already exists: %+v %v", res, err)
	}
	// Permanent error.
	srv.Allow("a2", "up", "t")
	srv.Fail(artifacttest.Failure{Code: codes.ResourceExhausted})
	var pe *artifact.Error
	if _, err := cl.Upload(ctx, artifact.UploadRequest{ArtifactID: "a2", Token: func() string { return "t" }, Open: payloadOf(data)}); !errors.As(err, &pe) || pe.Code != codes.ResourceExhausted {
		t.Fatalf("want resource exhausted, got %v", err)
	}

	// Download with an interruption after 1.5 MiB: resumes at the offset.
	srv.Allow("a1", "down", "dl")
	srv.Fail(artifacttest.Failure{Download: true, Code: codes.Unavailable, AfterBytes: 3 << 19})
	p := filepath.Join(t.TempDir(), "a1.part")
	h, err := cl.Download(ctx, artifact.DownloadRequest{ArtifactID: "a1", Token: func() string { return "dl" }, Path: p})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	if !bytes.Equal(got, data) || h.GetSha256() != res.SHA256 {
		t.Fatal("downloaded data differs")
	}
	if len(srv.Offsets) != 2 || srv.Offsets[1] != 3<<19 {
		t.Fatalf("offsets %v", srv.Offsets)
	}
	// Check callback aborts before data.
	os.Remove(p)
	if _, err := cl.Download(ctx, artifact.DownloadRequest{ArtifactID: "a1", Token: func() string { return "dl" }, Path: p,
		Check: func(*agentv1.DownloadHeader) error { return errors.New("wrong arch") }}); err == nil || !strings.Contains(err.Error(), "wrong arch") {
		t.Fatalf("check: %v", err)
	}
	if _, err := os.Stat(p); err == nil {
		t.Fatal("partial file kept after a permanent failure")
	}
	// Expected sha mismatch.
	if _, err := cl.Download(ctx, artifact.DownloadRequest{ArtifactID: "a1", Token: func() string { return "dl" }, Path: p, ExpectSHA256: "00"}); err == nil {
		t.Fatal("sha mismatch accepted")
	}
	// Unknown artifact / token.
	if _, err := cl.Download(ctx, artifact.DownloadRequest{ArtifactID: "a1", Token: func() string { return "bad" }, Path: p}); !errors.Is(err, artifact.ErrTokenRejected) {
		t.Fatalf("want token rejected, got %v", err)
	}
	srv.Allow("nope", "down", "x")
	if _, err := cl.Download(ctx, artifact.DownloadRequest{ArtifactID: "nope", Token: func() string { return "x" }, Path: p}); !errors.As(err, &pe) || pe.Code != codes.NotFound {
		t.Fatalf("want not found, got %v", err)
	}
}

func TestDownloadResumeStaleOffset(t *testing.T) {
	srv := artifacttest.New()
	cl := fastClient(srv.Start(t))
	data := []byte(strings.Repeat("abc", 1000))
	srv.Put("a", &agentv1.ArtifactInfo{}, data, 0)
	srv.Allow("a", "down", "t")
	p := filepath.Join(t.TempDir(), "a.part")
	// A partial file of a different payload (same artifact id, other sha).
	os.WriteFile(p, []byte("zzzz"), 0o600)
	os.WriteFile(p+".json", []byte(`{"artifact_id":"a","size_bytes":3000,"sha256":"ff"}`), 0o600)
	if _, err := cl.Download(context.Background(), artifact.DownloadRequest{ArtifactID: "a", Token: func() string { return "t" }, Path: p}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	if !bytes.Equal(got, data) {
		t.Fatal("content differs")
	}
}

func TestDecompressRefusesHugeZstdWindow(t *testing.T) {
	// An empty frame whose header asks for a 1 GiB window (15 bytes of
	// input made the decoder allocate half a GiB).
	frame := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 20 << 3, 0x01, 0x00, 0x00}
	r, done, err := artifact.Decompress(bytes.NewReader(frame), artifact.CompressionZstd)
	if err == nil {
		defer done()
		_, err = io.ReadAll(r)
	}
	if err == nil {
		t.Fatal("a frame asking for a 1 GiB window was decoded")
	}
	// Normal payloads still work.
	p, err := artifact.NewPayload(context.Background(), artifact.CompressionZstd, func(ctx context.Context, w io.Writer) error {
		_, err := w.Write(bytes.Repeat([]byte("x"), 1<<20))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	r, done, err = artifact.Decompress(p, artifact.CompressionZstd)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if n, err := io.Copy(io.Discard, r); err != nil || n != 1<<20 {
		t.Fatalf("%d %v", n, err)
	}
}
