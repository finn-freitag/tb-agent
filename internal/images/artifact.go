package images

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/artifact"
)

var validArtifactID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)

// ArtifactCachePath is where artifact:<id> images are cached.
func (s *Store) ArtifactCachePath(id string) string {
	return filepath.Join(s.dir, "cache", "artifact-"+id)
}

// fetchArtifact downloads an ARTIFACT_KIND_IMAGE artifact once (resuming
// partial downloads), verifies its sha256, decompresses it (tar payloads are
// extracted under the protocol's rules) and returns the cached image file,
// or the image directory for "tar" images. Artifacts are immutable, so the
// cache is keyed by the artifact id alone; token changes don't matter.
func (s *Store) fetchArtifact(ctx context.Context, id string, img *agentv1.ImageSpec, progress func(done, total int64)) (string, error) {
	if !validArtifactID.MatchString(id) {
		return "", fmt.Errorf("images: invalid artifact id %q", id)
	}
	if s.artifacts == nil {
		return "", errors.New("images: artifact images need a dashboard connection")
	}
	dir := s.ArtifactCachePath(id)
	defer s.lock(dir)()
	if p, ok := cachedArtifact(dir); ok {
		if cacheMatches(dir, img.GetSha256()) {
			return p, nil
		}
		// The spec names a digest the cached copy was not verified
		// against (or nothing is recorded): fetch it again.
		s.log.Warn("cached image artifact does not match the expected sha256; fetching it again", "artifact", id)
		if err := os.RemoveAll(dir); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	part := filepath.Join(dir, "payload.part")
	tok := img.GetDownloadToken()
	h, err := s.artifacts.Download(ctx, artifact.DownloadRequest{
		ArtifactID: id, Token: func() string { return tok }, Path: part, ExpectSHA256: img.GetSha256(),
		Check: func(h *agentv1.DownloadHeader) error {
			if k := h.GetInfo().GetKind(); k != agentv1.ArtifactKind_ARTIFACT_KIND_IMAGE && k != agentv1.ArtifactKind_ARTIFACT_KIND_UNSPECIFIED {
				return fmt.Errorf("artifact %s is not an image (%s)", id, k)
			}
			need := h.GetSizeBytes() + max(h.GetContentSizeBytes(), h.GetSizeBytes())
			return artifact.CheckSpace(dir, need)
		},
		Progress: progress,
	})
	if err != nil {
		if errors.Is(err, artifact.ErrTokenRejected) {
			return "", fmt.Errorf("images: download of image artifact %s: %w", id, err)
		}
		return "", fmt.Errorf("images: artifact %s: %w", id, err)
	}
	format := h.GetInfo().GetFormat()
	if format == "" {
		format = img.GetFormat()
	}
	comp := h.GetInfo().GetCompression()
	s.log.Info("unpacking image artifact", "artifact", id, "format", format, "compression", comp)
	switch format {
	case artifact.FormatTar:
		tmp := filepath.Join(dir, "extract.tmp")
		_ = os.RemoveAll(tmp)
		free := artifact.FreeBytes(dir) - artifact.Reserve
		if _, err := artifact.ExtractFile(part, tmp, comp, artifact.ExtractLimits{MaxBytes: max(free, 1)}); err != nil {
			return "", fmt.Errorf("images: artifact %s: %w", id, err)
		}
		if err := os.Rename(filepath.Join(tmp, artifact.DataDir), filepath.Join(dir, "image.d")); err != nil {
			return "", err
		}
		_ = os.RemoveAll(tmp)
	case artifact.FormatQcow2, artifact.FormatRaw, artifact.FormatVHDX:
		limit := decompressLimit(h.GetContentSizeBytes(), dir)
		tmp := filepath.Join(dir, "image.tmp")
		if _, err := artifact.DecompressFile(part, tmp, comp, limit); err != nil {
			return "", fmt.Errorf("images: artifact %s: %w", id, err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, "image."+format)); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("images: artifact %s has unsupported format %q", id, format)
	}
	_ = os.Remove(part)
	// What the payload was verified against, for cache hits.
	if err := os.WriteFile(filepath.Join(dir, shaRecord), []byte(h.GetSha256()), 0o600); err != nil {
		return "", err
	}
	p, _ := cachedArtifact(dir)
	return p, nil
}

const shaRecord = "payload.sha256"

// cacheMatches: a cached artifact may be used if the spec names no digest or
// the recorded, verified digest equals it.
func cacheMatches(dir, want string) bool {
	want = strings.TrimPrefix(strings.TrimSpace(want), "sha256:")
	if want == "" {
		return true
	}
	got, err := os.ReadFile(filepath.Join(dir, shaRecord))
	return err == nil && strings.EqualFold(strings.TrimSpace(string(got)), want)
}

// decompressLimit bounds the decompressed size of an image: the announced
// content size or, if the artifact announces none (0), what fits on the
// disk next to the transfer reserve, like the tar path. A bomb must not be
// able to fill the disk.
func decompressLimit(announced int64, dir string) int64 {
	if announced > 0 {
		return announced
	}
	free := artifact.FreeBytes(dir)
	if free < 0 {
		return 1 << 40
	}
	return max(free-artifact.Reserve, 1)
}

func cachedArtifact(dir string) (string, bool) {
	if fi, err := os.Stat(filepath.Join(dir, "image.d")); err == nil && fi.IsDir() {
		return filepath.Join(dir, "image.d"), true
	}
	for _, f := range []string{artifact.FormatQcow2, artifact.FormatRaw, artifact.FormatVHDX} {
		p := filepath.Join(dir, "image."+f)
		if _, err := os.Stat(p); err == nil {
			return p, true
		}
	}
	return "", false
}
