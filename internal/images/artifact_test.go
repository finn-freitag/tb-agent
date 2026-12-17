package images

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/artifact"
	"github.com/finn-freitag/tb-agent/internal/artifact/artifacttest"
)

func compressed(t *testing.T, comp string, produce func(context.Context, io.Writer) error) ([]byte, int64) {
	p, err := artifact.NewPayload(context.Background(), comp, produce)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, p); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), p.ContentSize()
}

func TestFetchArtifact(t *testing.T) {
	artifact.Reserve = 0
	srv := artifacttest.New()
	cl := artifact.NewClient(srv.Start(t), nil)
	s, err := New(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := s.Fetch(ctx, &agentv1.ImageSpec{Url: "artifact:img-1"}, nil); err == nil {
		t.Fatal("artifact fetch without client accepted")
	}
	s.SetArtifacts(cl)

	disk := "QFI\xfb" + strings.Repeat("\x00", 1<<20) + "end"
	data, content := compressed(t, "zstd", func(_ context.Context, w io.Writer) error { _, err := io.WriteString(w, disk); return err })
	srv.Put("img-1", &agentv1.ArtifactInfo{Kind: agentv1.ArtifactKind_ARTIFACT_KIND_IMAGE, Format: "qcow2", Compression: "zstd"}, data, content)
	spec := &agentv1.ImageSpec{Url: "artifact:img-1", Format: "qcow2", DownloadToken: "old"}
	if _, err := s.Fetch(ctx, spec, nil); !errors.Is(err, artifact.ErrTokenRejected) {
		t.Fatalf("want token rejected, got %v", err)
	}
	srv.Allow("img-1", "down", "new")
	spec.DownloadToken = "new"
	p, err := s.Fetch(ctx, spec, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(p); string(got) != disk || filepath.Base(p) != "image.qcow2" {
		t.Fatalf("image %s differs", p)
	}
	// Cached: no second download, even with another token.
	spec.DownloadToken = "whatever"
	if p2, err := s.Fetch(ctx, spec, nil); err != nil || p2 != p || srv.Downloads != 2 {
		t.Fatalf("cache: %s %v downloads=%d", p2, err, srv.Downloads)
	}

	// tar image: extracted directory.
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "rootfs.img"), []byte("root"), 0o644)
	data, content = compressed(t, "zstd", func(ctx context.Context, w io.Writer) error {
		return artifact.WriteTar(ctx, w, src, &agentv1.ArtifactInfo{Kind: agentv1.ArtifactKind_ARTIFACT_KIND_IMAGE}, nil)
	})
	srv.Put("img-2", &agentv1.ArtifactInfo{Kind: agentv1.ArtifactKind_ARTIFACT_KIND_IMAGE, Format: "tar", Compression: "zstd"}, data, content)
	srv.Allow("img-2", "down", "t")
	p, err = s.Fetch(ctx, &agentv1.ImageSpec{Url: "artifact:img-2", DownloadToken: "t"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(p, "rootfs.img")); string(got) != "root" {
		t.Fatal("tar image not extracted")
	}
	// Backup artifacts are no images.
	srv.Put("bk", &agentv1.ArtifactInfo{Kind: agentv1.ArtifactKind_ARTIFACT_KIND_BACKUP, Format: "tar"}, data, content)
	srv.Allow("bk", "down", "t")
	if _, err := s.Fetch(ctx, &agentv1.ImageSpec{Url: "artifact:bk", DownloadToken: "t"}, nil); err == nil {
		t.Fatal("backup accepted as image")
	}
	if _, err := s.Fetch(ctx, &agentv1.ImageSpec{Url: "artifact:../x"}, nil); err == nil {
		t.Fatal("invalid id accepted")
	}
}

func TestFetchArtifactCacheChecksSHA(t *testing.T) {
	artifact.Reserve = 0
	srv := artifacttest.New()
	cl := artifact.NewClient(srv.Start(t), nil)
	s, err := New(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.SetArtifacts(cl)
	ctx := context.Background()
	disk := "QFI\xfb" + strings.Repeat("\x00", 4096)
	data, content := compressed(t, "zstd", func(_ context.Context, w io.Writer) error { _, err := io.WriteString(w, disk); return err })
	srv.Put("img-1", &agentv1.ArtifactInfo{Kind: agentv1.ArtifactKind_ARTIFACT_KIND_IMAGE, Format: "qcow2", Compression: "zstd"}, data, content)
	srv.Allow("img-1", "down", "t")
	sum := sha256.Sum256(data)
	good := hex.EncodeToString(sum[:])
	spec := &agentv1.ImageSpec{Url: "artifact:img-1", Format: "qcow2", DownloadToken: "t", Sha256: good}
	if _, err := s.Fetch(ctx, spec, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Fetch(ctx, spec, nil); err != nil || srv.Downloads != 1 {
		t.Fatalf("matching digest: %v downloads=%d", err, srv.Downloads)
	}
	// Someone replaced the cached file (or the cache belongs to another
	// content): a spec with another digest must not get it.
	spec.Sha256 = strings.Repeat("0", 64)
	if _, err := s.Fetch(ctx, spec, nil); err == nil {
		t.Fatal("cached image served for a different sha256")
	}
	if _, ok := cachedArtifact(s.ArtifactCachePath("img-1")); ok {
		t.Fatal("stale cache kept")
	}
}

func TestDecompressLimitWithoutAnnouncedSize(t *testing.T) {
	artifact.Reserve = 0
	dir := t.TempDir()
	if got := decompressLimit(123, dir); got != 123 {
		t.Fatalf("announced size ignored: %d", got)
	}
	got := decompressLimit(0, dir)
	free := artifact.FreeBytes(dir)
	if got <= 0 || (free >= 0 && got > free) {
		t.Fatalf("limit %d with %d free", got, free)
	}
}
