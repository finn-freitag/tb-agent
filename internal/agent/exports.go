package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"google.golang.org/protobuf/proto"

	"github.com/finn-freitag/tb-agent/internal/artifact"
	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/hostinfo"
	"github.com/finn-freitag/tb-agent/internal/version"
)

// Export states persisted in backup.json.
const (
	exportPending   = "pending"
	exportUploading = "uploading"
	exportDone      = "done"
	exportFailed    = "failed"
)

// exportMeta is the state of BackupSpec.export for one backup.
type exportMeta struct {
	ArtifactID string `json:"artifact_id"`
	State      string `json:"state"`
	Error      string `json:"error,omitempty"`
	SizeBytes  int64  `json:"size_bytes,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	// FailedToken is the hash of the upload token of the failed attempt: a
	// different token is the dashboard's request to retry.
	FailedToken string `json:"failed_token,omitempty"`

	message     string // not persisted
	done, total int64
}

// specExport returns the export target of a backup in the spec (nil = none).
func specExport(spec *agentv1.DeviceSpec, backupID string) *agentv1.ArtifactTarget {
	for _, b := range spec.GetBackups() {
		if b.GetBackupId() == backupID && b.GetExport().GetArtifactId() != "" {
			return b.GetExport()
		}
	}
	return nil
}

// exportStatusLocked reports BackupStatus.export of a stored backup.
func (m *Manager) exportStatusLocked(d *device, b *backupMeta) *agentv1.ExportStatus {
	if d.spec == nil {
		return nil
	}
	t := specExport(d.spec, b.ID)
	if t == nil {
		return nil
	}
	st := &agentv1.ExportStatus{ArtifactId: t.GetArtifactId(), State: agentv1.ExportState_EXPORT_STATE_PENDING}
	e := b.Export
	switch {
	case b.State == backupFailed:
		st.State, st.Error = agentv1.ExportState_EXPORT_STATE_FAILED, "the backup failed"
	case e == nil || e.ArtifactID != t.GetArtifactId():
		if b.State != backupReady {
			st.Message = "waiting for the backup"
		}
	case e.State == exportDone:
		st.State, st.SizeBytes, st.Sha256 = agentv1.ExportState_EXPORT_STATE_DONE, e.SizeBytes, e.SHA256
	case e.State == exportFailed:
		st.State, st.Error = agentv1.ExportState_EXPORT_STATE_FAILED, e.Error
	case e.State == exportUploading:
		st.State, st.Message, st.DoneBytes, st.TotalBytes = agentv1.ExportState_EXPORT_STATE_UPLOADING, e.message, e.done, e.total
	default:
		st.Message = e.message
	}
	if st.State == agentv1.ExportState_EXPORT_STATE_PENDING && m.heldLocked(d, t.GetArtifactId()) {
		st.Message = "waiting for a new upload token"
	}
	return st
}

// nextExportLocked returns the next backup to export (nil = none).
func (m *Manager) nextExportLocked(d *device) (*backupMeta, *agentv1.ArtifactTarget) {
	if d.spec == nil || d.deleting {
		return nil, nil
	}
	for _, bs := range d.spec.GetBackups() {
		t := bs.GetExport()
		if t.GetArtifactId() == "" {
			continue
		}
		var meta *backupMeta
		for _, b := range d.backups {
			if b.ID == bs.GetBackupId() {
				meta = b
			}
		}
		if meta == nil || meta.State != backupReady {
			continue
		}
		if e := meta.Export; e != nil && e.ArtifactID == t.GetArtifactId() {
			if e.State == exportDone || (e.State == exportFailed && e.FailedToken == artifact.TokenHash(t.GetUploadToken())) {
				continue
			}
		}
		if m.heldLocked(d, t.GetArtifactId()) {
			continue
		}
		return meta, proto.Clone(t).(*agentv1.ArtifactTarget)
	}
	return nil, nil
}

// runExports uploads requested backup exports, one at a time.
func (m *Manager) runExports(ctx context.Context, d *device, drv driver.Driver) {
	for ctx.Err() == nil {
		m.mu.Lock()
		meta, target := m.nextExportLocked(d)
		if meta == nil {
			m.mu.Unlock()
			return
		}
		spec := proto.Clone(d.spec).(*agentv1.DeviceSpec)
		meta.Export = &exportMeta{ArtifactID: target.GetArtifactId(), State: exportUploading, message: "Preparing export"}
		m.setStatusLocked(d, m.statusLocked(d))
		m.mu.Unlock()
		m.exportBackup(ctx, d, drv, spec, meta, target.GetArtifactId())
	}
}

func (m *Manager) exportBackup(ctx context.Context, d *device, drv driver.Driver, spec *agentv1.DeviceSpec, meta *backupMeta, artifactID string) {
	key := "export:" + meta.ID + ":" + artifactID
	wctx, done := m.beginWork(ctx, d, key)
	defer done()
	update := func(f func(e *exportMeta)) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if meta.Export != nil && meta.Export.ArtifactID == artifactID {
			f(meta.Export)
		}
		m.setStatusLocked(d, m.statusLocked(d))
	}
	finish := func(f func(e *exportMeta)) {
		update(f)
		m.mu.Lock()
		if err := m.saveBackupMeta(d.id, meta); err != nil {
			m.log.Error("cannot save backup metadata", "device", d.id, "err", err)
		}
		m.mu.Unlock()
	}
	var usedToken string
	fail := func(err error) {
		m.log.Warn("backup export failed", "device", d.id, "backup", meta.ID, "artifact", artifactID, "err", err)
		finish(func(e *exportMeta) {
			e.State, e.Error, e.message, e.FailedToken = exportFailed, err.Error(), "", artifact.TokenHash(usedToken)
		})
	}
	ab, ok := drv.(driver.ArtifactBackuper)
	if !ok || !ab.BackupArtifactsSupported() || m.artifacts == nil || !validArtifactID.MatchString(artifactID) {
		m.mu.Lock()
		usedToken = m.tokenLocked(d, artifactID)
		m.mu.Unlock()
		switch {
		case !validArtifactID.MatchString(artifactID):
			fail(fmt.Errorf("invalid artifact id %q", artifactID))
		case m.artifacts == nil:
			fail(errors.New("no dashboard connection for artifact transfers"))
		default:
			fail(fmt.Errorf("the %s driver cannot export backups on this node", d.driver))
		}
		return
	}
	staging, err := m.stagingDir("export-" + artifactID)
	if err != nil {
		fail(err)
		return
	}
	defer os.RemoveAll(staging)

	m.log.Info("exporting backup", "device", d.id, "backup", meta.ID, "artifact", artifactID)
	b := m.driverBackup(d.id, meta.ID)
	exp, err := ab.ExportBackup(wctx, spec, b, staging, func(msg string) { update(func(e *exportMeta) { e.message = msg }) })
	if err != nil {
		m.finishExportErr(d, meta, artifactID, key, err, &usedToken, fail)
		return
	}
	_, _, content, err := artifact.ScanDir(exp.Dir)
	if err != nil {
		fail(err)
		return
	}
	info := &agentv1.ArtifactInfo{
		Kind: agentv1.ArtifactKind_ARTIFACT_KIND_BACKUP, Driver: d.driver, Backend: ab.ArtifactBackend(spec), Arch: hostinfo.Arch(),
		Format: artifact.FormatTar, Compression: artifact.CompressionZstd,
		TemplateId: spec.GetTemplate().GetId(), TemplateVersion: spec.GetTemplate().GetVersion(),
		Family: spec.GetTemplate().GetFamily(), GuestProfile: spec.GetTemplate().GetGuestProfile(),
		SourceDeviceId: d.id, SourceBackupId: meta.ID, CreatedUnix: meta.CreatedUnix,
		MinStorageGb: exp.MinStorageGB, Resources: spec.GetResources(), PasswordRevision: meta.PasswordRevision,
		Params: exp.Params, AgentVersion: version.Version,
	}
	res, err := m.upload(wctx, d, artifactID, info, &usedToken, func(ctx context.Context, w io.Writer, progress func(int64)) error {
		return artifact.WriteTar(ctx, w, exp.Dir, info, progress)
	}, content, func(doneBytes, contentDone int64) {
		update(func(e *exportMeta) {
			e.done, e.message = doneBytes, fmt.Sprintf("Uploading (%d%%)", percent(contentDone, content))
		})
	})
	if err != nil {
		m.finishExportErr(d, meta, artifactID, key, err, &usedToken, fail)
		return
	}
	m.log.Info("backup exported", "device", d.id, "backup", meta.ID, "artifact", artifactID, "size_mb", res.SizeBytes>>20)
	finish(func(e *exportMeta) {
		e.State, e.Error, e.message, e.SizeBytes, e.SHA256, e.FailedToken = exportDone, "", "", res.SizeBytes, res.SHA256, ""
		e.done, e.total = res.SizeBytes, res.SizeBytes
	})
}

// finishExportErr sorts out a failed export attempt: on hold for a new
// token, cancelled (dropped), or failed.
func (m *Manager) finishExportErr(d *device, meta *backupMeta, artifactID, key string, err error, used *string, fail func(error)) {
	m.mu.Lock()
	switch {
	case errors.Is(err, artifact.ErrTokenRejected):
		m.log.Warn("upload token rejected; waiting for a new one", "device", d.id, "artifact", artifactID)
		m.rejectLocked(d, artifactID, *used)
		if meta.Export != nil {
			meta.Export.State, meta.Export.message = exportPending, ""
		}
	case !workWantedLocked(d, key):
		// Export removed from the spec (or the device is deleted).
		meta.Export = nil
		_ = m.saveBackupMeta(d.id, meta)
	case errors.Is(err, context.Canceled):
		// Agent shutting down: try again next time.
		if meta.Export != nil {
			meta.Export.State, meta.Export.message = exportPending, ""
		}
	default:
		m.mu.Unlock()
		fail(err)
		return
	}
	m.setStatusLocked(d, m.statusLocked(d))
	m.mu.Unlock()
}

// upload streams produce's output (zstd compressed) as artifact id.
// contentTotal is the expected uncompressed size (for progress only).
// progress receives payload bytes sent and content bytes produced.
func (m *Manager) upload(ctx context.Context, d *device, id string, info *agentv1.ArtifactInfo, used *string,
	produce func(ctx context.Context, w io.Writer, progress func(int64)) error, contentTotal int64, progress func(done, content int64)) (*artifact.UploadResult, error) {
	var contentDone atomic.Int64
	var lastReport int64
	return m.artifacts.Upload(ctx, artifact.UploadRequest{
		ArtifactID: id,
		Token:      m.tokenFunc(d, id, used),
		Info:       info,
		Open: func(ctx context.Context) (io.ReadCloser, error) {
			contentDone.Store(0)
			lastReport = 0
			return artifact.NewPayload(ctx, info.GetCompression(), func(ctx context.Context, w io.Writer) error {
				return produce(ctx, w, func(n int64) { contentDone.Store(n) })
			})
		},
		ContentSize: func(rc io.ReadCloser) int64 {
			if p, ok := rc.(*artifact.Payload); ok {
				return p.ContentSize()
			}
			return contentTotal
		},
		Progress: func(done int64) {
			// Report every 1% of content (status updates are cheap but not free).
			if c := contentDone.Load(); contentTotal <= 0 || (c-lastReport)*100 >= contentTotal {
				lastReport = c
				progress(done, c)
			}
		},
	})
}
