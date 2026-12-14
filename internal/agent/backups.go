package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"google.golang.org/protobuf/proto"

	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/fsutil"
)

// Backups are stored per device in <data_dir>/backups/<device>/<backup>/:
// backup.json (metadata, written by the core) and data/ (the driver's
// backup.Dir). They are deleted with the device.

const (
	backupCreating = "creating"
	backupReady    = "ready"
	backupFailed   = "failed"
)

// backupTimeout bounds creating or restoring one backup.
const backupTimeout = 6 * time.Hour

type backupMeta struct {
	ID          string `json:"id"`
	State       string `json:"state"`
	CreatedUnix int64  `json:"created_unix"`
	Error       string `json:"error,omitempty"`
	// SizeBytes is the storage used by the backup (data dir + ExtraBytes).
	SizeBytes int64 `json:"size_bytes"`
	// ExtraBytes is what the driver stores outside the data dir.
	ExtraBytes int64 `json:"extra_bytes,omitempty"`
	// PasswordRevision whose password was active when the backup was made:
	// after a restore the device has that password again.
	PasswordRevision int64 `json:"password_revision"`
	// Export is the state of BackupSpec.export (protocol v0.9).
	Export *exportMeta `json:"export,omitempty"`

	message string // progress while creating (not persisted)
}

func (m *Manager) backupRoot() string {
	if m.backupDir != "" {
		return m.backupDir
	}
	return filepath.Join(filepath.Dir(m.store.file), "backups")
}

func (m *Manager) deviceBackupDir(id string) string { return filepath.Join(m.backupRoot(), id) }

func (m *Manager) backupPath(deviceID, backupID string) string {
	return filepath.Join(m.deviceBackupDir(deviceID), backupID)
}

func (m *Manager) driverBackup(deviceID, backupID string) driver.Backup {
	return driver.Backup{ID: backupID, Dir: filepath.Join(m.backupPath(deviceID, backupID), "data")}
}

// loadBackups reads the stored backups of a device. Backups that were being
// created when the agent stopped are marked failed.
func (m *Manager) loadBackups(id string) []*backupMeta {
	entries, err := os.ReadDir(m.deviceBackupDir(id))
	if err != nil {
		return nil
	}
	var out []*backupMeta
	for _, e := range entries {
		if !e.IsDir() || !validDeviceID.MatchString(e.Name()) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(m.backupPath(id, e.Name()), "backup.json"))
		if err != nil {
			continue
		}
		var meta backupMeta
		if json.Unmarshal(b, &meta) != nil || meta.ID != e.Name() {
			continue
		}
		if meta.State == backupCreating {
			meta.State, meta.Error = backupFailed, "interrupted (the agent was restarted while creating it)"
			_ = os.RemoveAll(filepath.Join(m.backupPath(id, meta.ID), "data"))
			meta.SizeBytes = 0
			_ = m.saveBackupMeta(id, &meta)
		}
		if e := meta.Export; e != nil && e.State == exportUploading {
			// An upload interrupted by a restart starts again from 0.
			e.State = exportPending
		}
		out = append(out, &meta)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedUnix < out[j].CreatedUnix })
	return out
}

func (m *Manager) saveBackupMeta(deviceID string, meta *backupMeta) error {
	dir := m.backupPath(deviceID, meta.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "backup.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "backup.json"))
}

// backupStatusesLocked reports stored backups plus the requested ones that
// don't exist yet (pending).
func (m *Manager) backupStatusesLocked(d *device) []*agentv1.BackupStatus {
	var out []*agentv1.BackupStatus
	have := map[string]bool{}
	for _, b := range d.backups {
		have[b.ID] = true
		st := &agentv1.BackupStatus{BackupId: b.ID, SizeMb: b.SizeBytes >> 20, CreatedUnix: b.CreatedUnix, Error: b.Error, Message: b.message}
		st.Export = m.exportStatusLocked(d, b)
		switch b.State {
		case backupCreating:
			st.State = agentv1.BackupState_BACKUP_STATE_CREATING
		case backupReady:
			st.State = agentv1.BackupState_BACKUP_STATE_READY
		default:
			st.State = agentv1.BackupState_BACKUP_STATE_FAILED
		}
		out = append(out, st)
	}
	if d.spec != nil && !d.deleting {
		for _, bs := range d.spec.GetBackups() {
			if !have[bs.GetBackupId()] {
				have[bs.GetBackupId()] = true
				st := &agentv1.BackupStatus{BackupId: bs.GetBackupId(), State: agentv1.BackupState_BACKUP_STATE_PENDING}
				if t := bs.GetExport(); t.GetArtifactId() != "" {
					st.Export = &agentv1.ExportStatus{ArtifactId: t.GetArtifactId(), State: agentv1.ExportState_EXPORT_STATE_PENDING, Message: "waiting for the backup"}
				}
				out = append(out, st)
			}
		}
	}
	return out
}

func backupsEqual(a, b []*agentv1.BackupStatus) bool {
	return slices.EqualFunc(a, b, func(x, y *agentv1.BackupStatus) bool { return proto.Equal(x, y) })
}

// backupsPendingLocked reports whether backup work is due for the device.
func (m *Manager) backupsPendingLocked(d *device) bool {
	if d.spec == nil || d.deleting || !d.ensured {
		return false
	}
	want := map[string]bool{}
	for _, bs := range d.spec.GetBackups() {
		want[bs.GetBackupId()] = true
	}
	have := map[string]bool{}
	for _, b := range d.backups {
		have[b.ID] = true
		if !want[b.ID] {
			return true // to delete
		}
	}
	for id := range want {
		if !have[id] {
			return true // to create
		}
	}
	if meta, _ := m.nextExportLocked(d); meta != nil {
		return true
	}
	if m.captureWorkLocked(d, false) != nil {
		return true
	}
	r := d.spec.GetRestore()
	if r.GetArtifact() != nil && m.heldLocked(d, r.GetArtifact().GetArtifactId()) {
		return false // on hold until the spec carries a new token
	}
	return r.GetRevision() != 0 && r.GetRevision() != d.restoreRev
}

// runBackups deletes unwanted backups, creates requested ones and applies a
// requested restore. Failures are reported per backup / in restore_error and
// are not retried.
func (m *Manager) runBackups(ctx context.Context, d *device, drv driver.Driver) {
	m.mu.Lock()
	if !m.backupsPendingLocked(d) {
		m.mu.Unlock()
		return
	}
	bk, _ := drv.(driver.Backuper)
	d.busy = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		d.busy = false
		m.mu.Unlock()
	}()

	// 1. Delete backups that are no longer wanted.
	for {
		m.mu.Lock()
		var victim *backupMeta
		want := map[string]bool{}
		for _, bs := range d.spec.GetBackups() {
			want[bs.GetBackupId()] = true
		}
		for _, b := range d.backups {
			if !want[b.ID] {
				victim = b
				break
			}
		}
		m.mu.Unlock()
		if victim == nil {
			break
		}
		m.log.Info("deleting backup", "device", d.id, "backup", victim.ID)
		if bk != nil {
			if err := bk.DeleteBackup(ctx, d.id, m.driverBackup(d.id, victim.ID)); err != nil {
				m.log.Warn("deleting backup failed", "device", d.id, "backup", victim.ID, "err", err)
				m.mu.Lock()
				victim.State, victim.Error = backupFailed, "delete failed: "+err.Error()
				m.setStatusLocked(d, m.statusLocked(d))
				m.mu.Unlock()
				break
			}
		}
		_ = os.RemoveAll(m.backupPath(d.id, victim.ID))
		m.mu.Lock()
		d.backups = slices.DeleteFunc(d.backups, func(b *backupMeta) bool { return b == victim })
		m.setStatusLocked(d, m.statusLocked(d))
		m.mu.Unlock()
	}

	// 2. Create requested backups, in order.
	for {
		m.mu.Lock()
		if d.deleting || d.spec == nil {
			m.mu.Unlock()
			return
		}
		have := map[string]bool{}
		for _, b := range d.backups {
			have[b.ID] = true
		}
		var next string
		for _, bs := range d.spec.GetBackups() {
			if id := bs.GetBackupId(); !have[id] && validDeviceID.MatchString(id) {
				next = id
				break
			}
		}
		if next == "" {
			m.mu.Unlock()
			break
		}
		spec := proto.Clone(d.spec).(*agentv1.DeviceSpec)
		meta := &backupMeta{ID: next, State: backupCreating, CreatedUnix: time.Now().Unix(), PasswordRevision: d.pwRev, message: "Starting"}
		d.backups = append(d.backups, meta)
		m.setStatusLocked(d, m.statusLocked(d))
		m.mu.Unlock()
		m.createBackup(ctx, d, bk, spec, meta)
	}

	// 3. Exports of READY backups.
	m.runExports(ctx, d, drv)

	// 4. Restore.
	m.mu.Lock()
	if d.deleting || d.spec == nil {
		m.mu.Unlock()
		return
	}
	r := proto.Clone(d.spec.GetRestore()).(*agentv1.RestoreSpec)
	if d.spec.GetRestore() == nil || r.GetRevision() == 0 || r.GetRevision() == d.restoreRev {
		m.mu.Unlock()
		return
	}
	spec := proto.Clone(d.spec).(*agentv1.DeviceSpec)
	if r.GetArtifact() != nil {
		held := m.heldLocked(d, r.GetArtifact().GetArtifactId())
		m.mu.Unlock()
		if !held {
			m.restoreArtifact(ctx, d, drv, spec, true)
		}
		return
	}
	var meta *backupMeta
	for _, b := range d.backups {
		if b.ID == r.GetBackupId() {
			meta = b
		}
	}
	var pre string
	switch {
	case bk == nil || !bk.BackupsSupported():
		pre = fmt.Sprintf("the %s driver cannot restore backups on this node", d.driver)
	case meta == nil:
		pre = "backup not found on the node"
	case meta.State != backupReady:
		pre = "backup is not usable: " + meta.Error
	}
	if pre != "" {
		d.restoreRev, d.restoreErr = r.GetRevision(), pre
		m.persistLocked()
		m.setStatusLocked(d, m.statusLocked(d))
		m.mu.Unlock()
		return
	}
	pwRev := meta.PasswordRevision
	st := m.statusLocked(d)
	st.State, st.Ready, st.Message = agentv1.DeviceState_DEVICE_STATE_PROVISIONING, false, "Restoring backup"
	m.setStatusLocked(d, st)
	m.mu.Unlock()

	m.log.Info("restoring backup", "device", d.id, "backup", r.GetBackupId())
	m.fwd.Remove(d.id)
	rctx, cancel := context.WithTimeout(ctx, backupTimeout)
	err := bk.RestoreBackup(rctx, spec, m.driverBackup(d.id, r.GetBackupId()), func(msg string) {
		m.mu.Lock()
		defer m.mu.Unlock()
		st := m.statusLocked(d)
		st.State, st.Ready, st.Message = agentv1.DeviceState_DEVICE_STATE_PROVISIONING, false, msg
		m.setStatusLocked(d, st)
	})
	cancel()

	m.mu.Lock()
	defer m.mu.Unlock()
	d.restoreRev, d.restoreErr = r.GetRevision(), ""
	if err != nil {
		m.log.Error("restoring backup failed", "device", d.id, "backup", r.GetBackupId(), "err", err)
		d.restoreErr = err.Error()
	} else {
		m.log.Info("backup restored", "device", d.id, "backup", r.GetBackupId())
		// The device has the password of the backup's time again; a newer
		// password from the spec gets applied once it is ready.
		d.pwRev, d.pwErr, d.pwFails, d.pwRetryAt = pwRev, "", 0, time.Time{}
	}
	// Converge again (start it, re-run readiness).
	d.ensured, d.everReady, d.readyAt = false, false, time.Time{}
	m.persistLocked()
	st = m.statusLocked(d)
	st.Ready, st.Message = false, "Booting"
	if err != nil {
		st.Message = "Restore failed: " + err.Error()
	}
	m.setStatusLocked(d, st)
	m.kickLocked(d)
}

func (m *Manager) createBackup(ctx context.Context, d *device, bk driver.Backuper, spec *agentv1.DeviceSpec, meta *backupMeta) {
	b := m.driverBackup(d.id, meta.ID)
	fail := func(err error) {
		m.log.Warn("backup failed", "device", d.id, "backup", meta.ID, "err", err)
		_ = os.RemoveAll(b.Dir)
		m.mu.Lock()
		meta.State, meta.Error, meta.message, meta.SizeBytes = backupFailed, err.Error(), "", 0
		_ = m.saveBackupMeta(d.id, meta)
		m.setStatusLocked(d, m.statusLocked(d))
		m.mu.Unlock()
	}
	if bk == nil || !bk.BackupsSupported() {
		fail(fmt.Errorf("the %s driver cannot back up devices on this node", d.driver))
		return
	}
	if err := m.saveBackupMeta(d.id, meta); err != nil {
		fail(err)
		return
	}
	_ = os.RemoveAll(b.Dir)
	if err := os.MkdirAll(b.Dir, 0o700); err != nil {
		fail(err)
		return
	}
	m.log.Info("creating backup", "device", d.id, "backup", meta.ID)
	bctx, cancel := context.WithTimeout(ctx, backupTimeout)
	extra, err := bk.CreateBackup(bctx, spec, b, func(msg string) {
		m.mu.Lock()
		defer m.mu.Unlock()
		meta.message = msg
		m.setStatusLocked(d, m.statusLocked(d))
	})
	cancel()
	if err != nil {
		if bk != nil {
			_ = bk.DeleteBackup(context.WithoutCancel(ctx), d.id, b)
		}
		fail(err)
		return
	}
	m.mu.Lock()
	meta.State, meta.message, meta.ExtraBytes = backupReady, "", extra
	meta.SizeBytes = fsutil.Usage(b.Dir) + extra
	if err := m.saveBackupMeta(d.id, meta); err != nil {
		m.log.Error("cannot save backup metadata", "device", d.id, "err", err)
	}
	m.setStatusLocked(d, m.statusLocked(d))
	m.mu.Unlock()
	m.log.Info("backup created", "device", d.id, "backup", meta.ID, "size_mb", meta.SizeBytes>>20)
}

// removeBackups deletes all stored backups of a destroyed device.
func (m *Manager) removeBackups(id string) {
	if err := os.RemoveAll(m.deviceBackupDir(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		m.log.Warn("cannot remove backups of destroyed device", "device", id, "err", err)
	}
}

// backupUsageLocked sums the storage used by all stored backups (MB).
func (m *Manager) backupUsageLocked() int64 {
	var total int64
	for _, d := range m.devices {
		for _, b := range d.backups {
			total += b.SizeBytes
		}
	}
	return total >> 20
}
