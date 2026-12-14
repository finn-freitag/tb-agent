package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"google.golang.org/protobuf/proto"

	"github.com/finn-freitag/tb-agent/internal/artifact"
	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/hostinfo"
	"github.com/finn-freitag/tb-agent/internal/version"
)

// Image captures (DeviceSpec.image_captures) are persisted per device in
// <backups>/<device>/captures.json, so READY/FAILED results and images
// waiting for a new upload token survive agent restarts. Captures that were
// being created when the agent stopped are failed.

const (
	captureCreating  = "creating"
	captureUploading = "uploading"
	captureReady     = "ready"
	captureFailed    = "failed"
)

type captureMeta struct {
	ID           string            `json:"id"`
	ArtifactID   string            `json:"artifact_id"`
	BackupID     string            `json:"backup_id,omitempty"`
	State        string            `json:"state"`
	Error        string            `json:"error,omitempty"`
	Notes        string            `json:"notes,omitempty"`
	SizeBytes    int64             `json:"size_bytes,omitempty"`
	SHA256       string            `json:"sha256,omitempty"`
	Format       string            `json:"format,omitempty"`
	Compression  string            `json:"compression,omitempty"`
	Arch         string            `json:"arch,omitempty"`
	MinStorageGB int64             `json:"min_storage_gb,omitempty"`
	Generalized  bool              `json:"generalized,omitempty"`
	Backend      string            `json:"backend,omitempty"`
	Params       map[string]string `json:"params,omitempty"`
	CreatedUnix  int64             `json:"created_unix,omitempty"`
	// Staging holds the image while uploading (kept while the upload
	// token is rejected).
	Staging   string `json:"staging,omitempty"`
	ImagePath string `json:"image_path,omitempty"`

	message     string
	done, total int64
}

func (m *Manager) capturesFile(id string) string {
	return filepath.Join(m.deviceBackupDir(id), "captures.json")
}

func (m *Manager) loadCaptures(id string) []*captureMeta {
	b, err := os.ReadFile(m.capturesFile(id))
	if err != nil {
		return nil
	}
	var out []*captureMeta
	if json.Unmarshal(b, &out) != nil {
		return nil
	}
	changed := false
	for _, c := range out {
		switch c.State {
		case captureCreating:
			c.State, c.Error, changed = captureFailed, "interrupted (the agent was restarted while creating the image)", true
		case captureUploading:
			if _, err := os.Stat(c.ImagePath); err != nil {
				c.State, c.Error, changed = captureFailed, "interrupted (the image is gone)", true
			}
		}
		if c.State == captureFailed && c.Staging != "" {
			_ = os.RemoveAll(c.Staging)
			c.Staging, c.ImagePath = "", ""
		}
	}
	if changed {
		_ = m.saveCaptures(id, out)
	}
	return out
}

func (m *Manager) saveCaptures(id string, cs []*captureMeta) error {
	if len(cs) == 0 {
		err := os.Remove(m.capturesFile(id))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(m.deviceBackupDir(id), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cs, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.capturesFile(id) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.capturesFile(id))
}

func (m *Manager) captureStatusesLocked(d *device) []*agentv1.ImageCaptureStatus {
	if d.spec == nil {
		return nil
	}
	var out []*agentv1.ImageCaptureStatus
	for _, cs := range d.spec.GetImageCaptures() {
		st := &agentv1.ImageCaptureStatus{CaptureId: cs.GetCaptureId(), ArtifactId: cs.GetTarget().GetArtifactId(), State: agentv1.CaptureState_CAPTURE_STATE_PENDING}
		for _, c := range d.captures {
			if c.ID != cs.GetCaptureId() {
				continue
			}
			st.ArtifactId, st.Message, st.Error = c.ArtifactID, c.message, c.Error
			st.DoneBytes, st.TotalBytes = c.done, c.total
			switch c.State {
			case captureCreating:
				st.State = agentv1.CaptureState_CAPTURE_STATE_CREATING
			case captureUploading:
				st.State = agentv1.CaptureState_CAPTURE_STATE_UPLOADING
				if m.heldLocked(d, c.ArtifactID) {
					st.Message = "waiting for a new upload token"
				}
			case captureReady:
				st.State = agentv1.CaptureState_CAPTURE_STATE_READY
				st.SizeBytes, st.Sha256 = c.SizeBytes, c.SHA256
			default:
				st.State = agentv1.CaptureState_CAPTURE_STATE_FAILED
			}
			if st.Message == "" {
				st.Message = c.Notes
			}
			if c.State == captureUploading || c.State == captureReady {
				st.Format, st.Compression, st.Arch, st.MinStorageGb = c.Format, c.Compression, c.Arch, c.MinStorageGB
			}
		}
		out = append(out, st)
	}
	return out
}

func capturesEqual(a, b []*agentv1.ImageCaptureStatus) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !proto.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

// captureWorkLocked returns the next capture to work on: one that has no
// state yet, or an upload that may be retried. It also forgets captures the
// spec no longer lists (deleting their staged images).
func (m *Manager) captureWorkLocked(d *device, forget bool) *agentv1.ImageCaptureSpec {
	if d.spec == nil || d.deleting {
		return nil
	}
	want := map[string]bool{}
	for _, cs := range d.spec.GetImageCaptures() {
		want[cs.GetCaptureId()] = true
	}
	if forget {
		kept := d.captures[:0]
		changed := false
		for _, c := range d.captures {
			if want[c.ID] || c.State == captureCreating || (d.work != nil && d.work.key == "capture:"+c.ID) {
				kept = append(kept, c)
				continue
			}
			changed = true
			if c.Staging != "" {
				_ = os.RemoveAll(c.Staging)
			}
		}
		d.captures = kept
		if changed {
			_ = m.saveCaptures(d.id, d.captures)
		}
	}
	for _, cs := range d.spec.GetImageCaptures() {
		var meta *captureMeta
		for _, c := range d.captures {
			if c.ID == cs.GetCaptureId() {
				meta = c
			}
		}
		if meta == nil {
			return cs
		}
		if meta.State == captureUploading && !m.heldLocked(d, meta.ArtifactID) {
			return cs
		}
	}
	return nil
}

// runCapturesStep runs pending captures (after backup work).
func (m *Manager) runCapturesStep(ctx context.Context, d *device, drv driver.Driver) {
	m.mu.Lock()
	if m.captureWorkLocked(d, true) == nil {
		m.mu.Unlock()
		return
	}
	d.busy = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		d.busy = false
		m.mu.Unlock()
	}()
	m.runCaptures(ctx, d, drv)
}

// runCaptures creates and uploads requested image captures, one at a time.
func (m *Manager) runCaptures(ctx context.Context, d *device, drv driver.Driver) {
	for ctx.Err() == nil {
		m.mu.Lock()
		cs := m.captureWorkLocked(d, true)
		if cs == nil {
			m.mu.Unlock()
			return
		}
		cs = proto.Clone(cs).(*agentv1.ImageCaptureSpec)
		spec := proto.Clone(d.spec).(*agentv1.DeviceSpec)
		var meta *captureMeta
		for _, c := range d.captures {
			if c.ID == cs.GetCaptureId() {
				meta = c
			}
		}
		if meta == nil {
			meta = &captureMeta{ID: cs.GetCaptureId(), ArtifactID: cs.GetTarget().GetArtifactId(), BackupID: cs.GetBackupId(),
				State: captureCreating, CreatedUnix: time.Now().Unix(), message: "Starting"}
			d.captures = append(d.captures, meta)
		}
		m.setStatusLocked(d, m.statusLocked(d))
		m.mu.Unlock()
		m.capture(ctx, d, drv, spec, cs, meta)
	}
}

func (m *Manager) capture(ctx context.Context, d *device, drv driver.Driver, spec *agentv1.DeviceSpec, cs *agentv1.ImageCaptureSpec, meta *captureMeta) {
	key := "capture:" + meta.ID
	wctx, done := m.beginWork(ctx, d, key)
	defer done()
	update := func(f func()) {
		m.mu.Lock()
		defer m.mu.Unlock()
		f()
		m.setStatusLocked(d, m.statusLocked(d))
	}
	save := func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if err := m.saveCaptures(d.id, d.captures); err != nil {
			m.log.Error("cannot save capture state", "device", d.id, "err", err)
		}
	}
	fail := func(err error) {
		m.log.Warn("image capture failed", "device", d.id, "capture", meta.ID, "err", err)
		update(func() {
			if meta.Staging != "" {
				_ = os.RemoveAll(meta.Staging)
			}
			meta.State, meta.Error, meta.message, meta.Staging, meta.ImagePath = captureFailed, err.Error(), "", "", ""
		})
		save()
	}
	// The spec no longer wants it (removed or device deleted): forget it.
	dropIfUnwanted := func() bool {
		m.mu.Lock()
		wanted := workWantedLocked(d, key)
		if !wanted {
			if meta.Staging != "" {
				_ = os.RemoveAll(meta.Staging)
			}
			for i, c := range d.captures {
				if c == meta {
					d.captures = append(d.captures[:i], d.captures[i+1:]...)
					break
				}
			}
			_ = m.saveCaptures(d.id, d.captures)
			m.setStatusLocked(d, m.statusLocked(d))
		}
		m.mu.Unlock()
		return !wanted
	}

	if meta.State == captureCreating {
		ic, ok := drv.(driver.ImageCapturer)
		var b *driver.Backup
		if cs.GetBackupId() != "" {
			m.mu.Lock()
			for _, bm := range d.backups {
				if bm.ID == cs.GetBackupId() && bm.State == backupReady {
					bb := m.driverBackup(d.id, bm.ID)
					b = &bb
				}
			}
			m.mu.Unlock()
		}
		switch {
		case !ok || !ic.ImageCaptureSupported():
			fail(fmt.Errorf("the %s driver cannot capture images on this node", d.driver))
			return
		case !validArtifactID.MatchString(meta.ArtifactID) || !validDeviceID.MatchString(meta.ID):
			fail(errors.New("invalid capture or artifact id"))
			return
		case m.artifacts == nil:
			fail(errors.New("no dashboard connection for artifact transfers"))
			return
		case cs.GetBackupId() != "" && b == nil:
			fail(fmt.Errorf("backup %s is not ready on the node", cs.GetBackupId()))
			return
		}
		staging, err := m.stagingDir("capture-" + meta.ID)
		if err != nil {
			fail(err)
			return
		}
		update(func() { meta.Staging, meta.message = staging, "Copying disks" })
		save()
		m.log.Info("capturing image", "device", d.id, "capture", meta.ID, "backup", cs.GetBackupId(), "generalize", cs.GetGeneralize())
		img, err := ic.CaptureImage(wctx, spec, driver.ImageCapture{ID: meta.ID, Backup: b, Generalize: cs.GetGeneralize(), Staging: staging},
			func(msg string) { update(func() { meta.message = msg }) })
		if err != nil {
			if dropIfUnwanted() {
				return
			}
			fail(err)
			return
		}
		update(func() {
			meta.State, meta.message, meta.ImagePath, meta.Format = captureUploading, "", img.Path, img.Format
			meta.Compression, meta.Arch, meta.MinStorageGB = artifact.CompressionZstd, hostinfo.Arch(), img.MinStorageGB
			meta.Generalized, meta.Notes, meta.Backend, meta.Params = img.Generalized, img.Notes, img.Backend, img.Params
		})
		save()
	}

	info := &agentv1.ArtifactInfo{
		Kind: agentv1.ArtifactKind_ARTIFACT_KIND_IMAGE, Driver: d.driver, Backend: meta.Backend, Arch: meta.Arch,
		Format: meta.Format, Compression: meta.Compression,
		TemplateId: spec.GetTemplate().GetId(), TemplateVersion: spec.GetTemplate().GetVersion(),
		Family: spec.GetTemplate().GetFamily(), GuestProfile: spec.GetTemplate().GetGuestProfile(),
		SourceDeviceId: d.id, SourceBackupId: meta.BackupID, CaptureId: meta.ID, CreatedUnix: meta.CreatedUnix,
		MinStorageGb: meta.MinStorageGB, Resources: spec.GetResources(), Generalized: meta.Generalized,
		Params: meta.Params, AgentVersion: version.Version,
	}
	var content int64
	produce := func(ctx context.Context, w io.Writer, progress func(int64)) error {
		return copyFileTo(ctx, w, meta.ImagePath, progress)
	}
	if meta.Format == artifact.FormatTar {
		_, _, content, _ = artifact.ScanDir(meta.ImagePath)
		produce = func(ctx context.Context, w io.Writer, progress func(int64)) error {
			return artifact.WriteTar(ctx, w, meta.ImagePath, info, progress)
		}
	} else if fi, err := os.Stat(meta.ImagePath); err == nil {
		content = fi.Size()
	}
	var used string
	res, err := m.upload(wctx, d, meta.ArtifactID, info, &used, produce, content, func(doneBytes, contentDone int64) {
		update(func() {
			meta.done, meta.message = doneBytes, fmt.Sprintf("Uploading (%d%%)", percent(contentDone, content))
		})
	})
	switch {
	case err == nil:
		m.log.Info("image captured", "device", d.id, "capture", meta.ID, "artifact", meta.ArtifactID, "size_mb", res.SizeBytes>>20)
		update(func() {
			_ = os.RemoveAll(meta.Staging)
			meta.State, meta.message, meta.SizeBytes, meta.SHA256, meta.Staging, meta.ImagePath = captureReady, "", res.SizeBytes, res.SHA256, "", ""
			meta.done, meta.total = res.SizeBytes, res.SizeBytes
		})
		save()
	case errors.Is(err, artifact.ErrTokenRejected):
		m.log.Warn("upload token rejected; keeping the image until a new one arrives", "device", d.id, "capture", meta.ID)
		update(func() {
			m.rejectLocked(d, meta.ArtifactID, used)
			meta.message, meta.done = "", 0
		})
	case dropIfUnwanted():
	case errors.Is(err, context.Canceled):
		// Agent shutting down: the image stays, the upload is retried.
	default:
		fail(err)
	}
}

// copyFileTo streams a file and reports the bytes copied.
func copyFileTo(ctx context.Context, w io.Writer, p string, progress func(int64)) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	buf := make([]byte, 1<<20)
	var n int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		k, err := f.Read(buf)
		if k > 0 {
			if _, werr := w.Write(buf[:k]); werr != nil {
				return werr
			}
			n += int64(k)
			progress(n)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
