package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"google.golang.org/protobuf/proto"

	"github.com/finn-freitag/tb-agent/internal/artifact"
	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/hostinfo"
)

// Restores from backup artifacts (RestoreSpec.artifact): download, verify,
// check compatibility, extract under the tar rules, then hand the data/ tree
// to the driver (ArtifactBackuper.ImportBackup) which replaces the disks of
// an existing device or creates a device that doesn't exist yet.

// artifactRestorePending reports whether the spec asks for an artifact
// restore that has not been applied.
func artifactRestorePending(d *device) bool {
	r := d.spec.GetRestore()
	return r.GetRevision() != 0 && r.GetArtifact() != nil && r.GetRevision() != d.restoreRev
}

// failedArtifactCreate: the device was to be created from an artifact and
// that failed. The agent never falls back to a fresh template install; it
// waits for a new restore revision (or DeleteDevice).
func failedArtifactCreate(d *device) bool {
	r := d.spec.GetRestore()
	return r.GetArtifact() != nil && r.GetRevision() == d.restoreRev && d.restoreErr != ""
}

// deviceExists asks the driver; ok=false if it can't tell right now.
func deviceExists(ctx context.Context, drv driver.Driver, id string) (exists, ok bool) {
	st, err := drv.Status(ctx, id)
	if err != nil {
		return false, false
	}
	return st.GetState() != agentv1.DeviceState_DEVICE_STATE_DESTROYED, true
}

// backupCompat checks an artifact header against the device before any
// payload byte is written.
func backupCompat(h *agentv1.DownloadHeader, drvName, backend string, res *agentv1.Resources, dir string) error {
	info := h.GetInfo()
	if info.GetKind() != agentv1.ArtifactKind_ARTIFACT_KIND_BACKUP {
		return fmt.Errorf("artifact is not a backup (%s)", info.GetKind())
	}
	if info.GetFormat() != artifact.FormatTar {
		return fmt.Errorf("backup artifact has format %q, want tar", info.GetFormat())
	}
	arch := hostinfo.Arch()
	if info.GetDriver() != drvName || info.GetBackend() != backend || info.GetArch() != arch {
		return fmt.Errorf("artifact is a %s backup, device is %s", describe(info.GetDriver(), info.GetBackend(), info.GetArch()), describe(drvName, backend, arch))
	}
	if s := res.GetStorageGb(); s > 0 && info.GetMinStorageGb() > s {
		return fmt.Errorf("the backup needs at least %d GB storage, the device has %d GB", info.GetMinStorageGb(), s)
	}
	content := h.GetContentSizeBytes()
	if content <= 0 {
		content = h.GetSizeBytes()
	}
	return artifact.CheckSpace(dir, h.GetSizeBytes()+content)
}

func describe(drv, backend, arch string) string {
	if backend != "" {
		return drv + "/" + backend + "/" + arch
	}
	return drv + "/" + arch
}

// restoreStem is the staging name of a device's restore of an artifact.
func restoreStem(deviceID, artifactID string) string {
	return "restore-" + deviceID + "-" + artifactID
}

// restoreArtifact applies spec.restore (with an artifact). existing tells
// whether the device exists on the node. It returns true if the restore
// finished (successfully or not) and false if it is on hold (rejected
// token) or was interrupted.
func (m *Manager) restoreArtifact(ctx context.Context, d *device, drv driver.Driver, spec *agentv1.DeviceSpec, existing bool) bool {
	r := spec.GetRestore()
	rev := r.GetRevision()
	src := r.GetArtifact()
	id := src.GetArtifactId()
	report := func(msg string) {
		m.mu.Lock()
		defer m.mu.Unlock()
		st := m.statusLocked(d)
		if !existing {
			st.State, st.Ready = agentv1.DeviceState_DEVICE_STATE_PROVISIONING, false
		}
		st.Message = msg
		m.setStatusLocked(d, st)
	}
	finish := func(err error, pwRev int64) {
		m.mu.Lock()
		defer m.mu.Unlock()
		d.restoreRev, d.restoreErr = rev, ""
		if err != nil {
			m.log.Error("restore from artifact failed", "device", d.id, "artifact", id, "err", err)
			d.restoreErr = err.Error()
		} else {
			m.log.Info("restored from artifact", "device", d.id, "artifact", id)
			d.pwRev, d.pwErr, d.pwFails, d.pwRetryAt = pwRev, "", 0, time.Time{}
		}
		d.ensured, d.everReady, d.readyAt = false, false, time.Time{}
		m.persistLocked()
		st := m.statusLocked(d)
		st.Ready, st.Message = false, "Booting"
		if err != nil {
			st.Message = "Restore failed: " + err.Error()
			if !existing {
				st.State = agentv1.DeviceState_DEVICE_STATE_FAILED
			}
		}
		m.setStatusLocked(d, st)
		m.kickLocked(d)
	}

	ab, ok := drv.(driver.ArtifactBackuper)
	switch {
	case r.GetBackupId() != "":
		finish(errors.New("the restore names both a local backup and an artifact"), 0)
		return true
	case !ok || !ab.BackupArtifactsSupported():
		finish(fmt.Errorf("the %s driver cannot restore backup artifacts on this node", d.driver), 0)
		return true
	case !validArtifactID.MatchString(id):
		finish(fmt.Errorf("invalid artifact id %q", id), 0)
		return true
	case m.artifacts == nil:
		finish(errors.New("no dashboard connection for artifact transfers"), 0)
		return true
	}
	m.mu.Lock()
	held := m.heldLocked(d, id)
	m.mu.Unlock()
	if held {
		if !existing {
			report("Waiting for a new download token")
		}
		return false
	}

	key := fmt.Sprintf("restore:%d", rev)
	wctx, done := m.beginWork(ctx, d, key)
	defer done()
	if err := os.MkdirAll(m.transferRoot(), 0o700); err != nil {
		finish(err, 0)
		return true
	}
	// Per device: two devices restoring the same artifact (or one device
	// restoring it again) must not share partial downloads or trees.
	stem := restoreStem(d.id, id)
	part := filepath.Join(m.transferRoot(), stem+".part")
	tree := filepath.Join(m.transferRoot(), stem+".d")
	cleanup := func() { _ = os.Remove(part); _ = os.Remove(part + ".json"); _ = os.RemoveAll(tree) }

	m.log.Info("restoring from artifact", "device", d.id, "artifact", id, "existing", existing)
	report("Downloading backup")
	backend := ab.ArtifactBackend(spec)
	var used string
	h, err := m.artifacts.Download(wctx, artifact.DownloadRequest{
		ArtifactID: id, Token: m.tokenFunc(d, id, &used), Path: part,
		Check: func(h *agentv1.DownloadHeader) error {
			return backupCompat(h, d.driver, backend, spec.GetResources(), m.transferRoot())
		},
		Progress: func(done, total int64) { report(fmt.Sprintf("Downloading backup (%d%%)", percent(done, total))) },
	})
	if err != nil {
		m.mu.Lock()
		wanted := workWantedLocked(d, key)
		m.mu.Unlock()
		switch {
		case errors.Is(err, artifact.ErrTokenRejected):
			m.log.Warn("download token rejected; waiting for a new one", "device", d.id, "artifact", id)
			m.mu.Lock()
			m.rejectLocked(d, id, used)
			m.mu.Unlock()
			if !existing {
				report("Waiting for a new download token")
			} else {
				report("")
			}
			return false
		case errors.Is(err, context.Canceled) || !wanted:
			// Keep the partial download for resuming if the same restore
			// is still wanted (agent shutdown); drop it otherwise.
			if !wanted {
				cleanup()
			}
			return false
		}
		cleanup()
		finish(err, 0)
		return true
	}
	defer cleanup()

	report("Verifying backup")
	_ = os.RemoveAll(tree)
	free := artifact.FreeBytes(m.transferRoot()) - artifact.Reserve
	man, err := artifact.ExtractFile(part, tree, h.GetInfo().GetCompression(), artifact.ExtractLimits{MaxBytes: max(free, 1)})
	_ = os.Remove(part)
	if err != nil {
		finish(err, 0)
		return true
	}
	// The manifest travels inside the verified payload; it must describe
	// the same content as the dashboard's record.
	if mi := man.GetInfo(); mi.GetDriver() != h.GetInfo().GetDriver() || mi.GetArch() != h.GetInfo().GetArch() ||
		mi.GetKind() != h.GetInfo().GetKind() || mi.GetBackend() != h.GetInfo().GetBackend() {
		finish(errors.New("the backup's manifest does not match the artifact"), 0)
		return true
	}

	info := proto.Clone(h.GetInfo()).(*agentv1.ArtifactInfo)
	// The backup's password is "known" only for the same device id.
	pwRev := int64(0)
	if info.GetSourceDeviceId() == d.id {
		pwRev = info.GetPasswordRevision()
	}
	if existing {
		m.fwd.Remove(d.id)
	}
	report("Restoring")
	err = ab.ImportBackup(wctx, spec, filepath.Join(tree, artifact.DataDir), info, report)
	if err != nil && !existing {
		// Never leave a half-created device behind.
		if derr := drv.Destroy(context.WithoutCancel(ctx), d.id); derr != nil {
			m.log.Warn("cannot remove partially restored device", "device", d.id, "err", derr)
		}
	}
	finish(err, pwRev)
	return true
}
