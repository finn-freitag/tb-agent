package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/artifact"
)

// Artifact transfers (protocol v0.9) share some plumbing: the staging
// directory, token bookkeeping and cancellation of running work items.
//
// Tokens are secrets: they are only read from the current spec (which the
// store persists with mode 0600, like passwords) and never logged or
// reported. To remember which token the dashboard rejected, only a short
// hash is kept (device.rejected).

// validArtifactID mirrors the protocol: [A-Za-z0-9-], at most 64 characters.
var validArtifactID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)

// transferTimeout bounds one export, capture or artifact restore.
const transferTimeout = 24 * time.Hour

func (m *Manager) transferRoot() string {
	if m.transferDir != "" {
		return m.transferDir
	}
	return filepath.Join(filepath.Dir(m.store.file), "transfers")
}

// stagingDir returns a fresh, empty directory below the transfer root.
func (m *Manager) stagingDir(name string) (string, error) {
	dir := filepath.Join(m.transferRoot(), name)
	if err := os.RemoveAll(dir); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// specTokens maps every artifact the spec references to its current token.
func specTokens(spec *agentv1.DeviceSpec) map[string]string {
	out := map[string]string{}
	for _, b := range spec.GetBackups() {
		if t := b.GetExport(); t.GetArtifactId() != "" {
			out[t.GetArtifactId()] = t.GetUploadToken()
		}
	}
	for _, c := range spec.GetImageCaptures() {
		if t := c.GetTarget(); t.GetArtifactId() != "" {
			out[t.GetArtifactId()] = t.GetUploadToken()
		}
	}
	if a := spec.GetRestore().GetArtifact(); a.GetArtifactId() != "" {
		out[a.GetArtifactId()] = a.GetDownloadToken()
	}
	if id, ok := imageArtifact(spec); ok {
		out[id] = spec.GetTemplate().GetImage().GetDownloadToken()
	}
	return out
}

// imageArtifact returns the artifact id of an artifact: template image.
func imageArtifact(spec *agentv1.DeviceSpec) (string, bool) {
	return strings.CutPrefix(spec.GetTemplate().GetImage().GetUrl(), "artifact:")
}

// tokenLocked returns the spec's current token for an artifact.
func (m *Manager) tokenLocked(d *device, id string) string {
	if d.spec == nil {
		return ""
	}
	return specTokens(d.spec)[id]
}

// tokenFunc reads the current token at every transfer attempt and records
// it, so a rejection can be attributed to the token that was actually sent.
func (m *Manager) tokenFunc(d *device, id string, used *string) func() string {
	return func() string {
		m.mu.Lock()
		defer m.mu.Unlock()
		*used = m.tokenLocked(d, id)
		return *used
	}
}

// heldLocked: the transfer of artifact id is on hold because the dashboard
// rejected the token the spec still carries.
func (m *Manager) heldLocked(d *device, id string) bool {
	h, ok := d.rejected[id]
	return ok && h == artifact.TokenHash(m.tokenLocked(d, id))
}

func (m *Manager) rejectLocked(d *device, id, token string) {
	if d.rejected == nil {
		d.rejected = map[string]string{}
	}
	d.rejected[id] = artifact.TokenHash(token)
}

// pruneRejectedLocked forgets rejections once the spec carries a different
// token (or no longer references the artifact).
func (m *Manager) pruneRejectedLocked(d *device) {
	if len(d.rejected) == 0 {
		return
	}
	toks := map[string]string{}
	if d.spec != nil {
		toks = specTokens(d.spec)
	}
	for id, h := range d.rejected {
		if tok, ok := toks[id]; !ok || artifact.TokenHash(tok) != h {
			delete(d.rejected, id)
		}
	}
}

func rejectedList(d *device) []string {
	if len(d.rejected) == 0 {
		return nil
	}
	out := make([]string, 0, len(d.rejected))
	for id := range d.rejected {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// workItem is a running, cancellable long operation of a device (export,
// capture, artifact restore). It is cancelled when the spec no longer asks
// for it or the device is deleted.
type workItem struct {
	key    string
	cancel context.CancelFunc
}

func (m *Manager) beginWork(ctx context.Context, d *device, key string) (context.Context, func()) {
	wctx, cancel := context.WithTimeout(ctx, transferTimeout)
	m.mu.Lock()
	d.work = &workItem{key: key, cancel: cancel}
	m.mu.Unlock()
	return wctx, func() {
		cancel()
		m.mu.Lock()
		if d.work != nil && d.work.key == key {
			d.work = nil
		}
		m.mu.Unlock()
	}
}

// workWantedLocked reports whether the spec still asks for a work item.
func workWantedLocked(d *device, key string) bool {
	if d.deleting || d.spec == nil {
		return false
	}
	kind, rest, _ := strings.Cut(key, ":")
	switch kind {
	case "export":
		bid, aid, _ := strings.Cut(rest, ":")
		for _, b := range d.spec.GetBackups() {
			if b.GetBackupId() == bid && b.GetExport().GetArtifactId() == aid {
				return true
			}
		}
	case "capture":
		for _, c := range d.spec.GetImageCaptures() {
			if c.GetCaptureId() == rest {
				return true
			}
		}
	case "restore":
		return fmt.Sprint(d.spec.GetRestore().GetRevision()) == rest
	}
	return false
}

func (m *Manager) cancelUnwantedLocked(d *device) {
	if d.work != nil && !workWantedLocked(d, d.work.key) {
		m.log.Info("cancelling work no longer requested", "device", d.id, "work", d.work.key)
		d.work.cancel()
	}
}

// percent formats transfer progress.
func percent(done, total int64) int64 {
	if total <= 0 {
		return 0
	}
	return min(done*100/total, 99)
}

// cleanTransfers removes staging leftovers of an earlier agent run: staged
// exports and extracted restores. Partial restore downloads stay (they are
// resumed) and so do captured images that wait for their upload.
func (m *Manager) cleanTransfers() {
	m.cleanTransfersAt(time.Now())
}

// stalePartial: partial restore downloads older than this are not resumed
// (the dashboard's tokens and the artifact itself expire too).
const stalePartial = 72 * time.Hour

func (m *Manager) cleanTransfersAt(now time.Time) {
	entries, err := os.ReadDir(m.transferRoot())
	if err != nil {
		return
	}
	keep := map[string]bool{}
	for _, d := range m.devices {
		for _, c := range d.captures {
			if c.Staging != "" {
				keep[filepath.Base(c.Staging)] = true
			}
		}
	}
	for _, e := range entries {
		n := e.Name()
		if keep[n] {
			continue
		}
		if strings.HasPrefix(n, "restore-") && (strings.HasSuffix(n, ".part") || strings.HasSuffix(n, ".part.json")) {
			if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime()) < stalePartial {
				continue
			}
		}
		_ = os.RemoveAll(filepath.Join(m.transferRoot(), n))
	}
}
