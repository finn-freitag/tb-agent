package android

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/driver/dirbackup"
	"github.com/finn-freitag/tb-agent/internal/fsutil"
)

var _ driver.Backuper = (*Driver)(nil)

// BackupsSupported implements driver.Backuper: redroid devices (a copy of
// their /data directory) and emulator devices (a copy of the AVD
// directory). Cuttlefish devices can't be backed up.
func (d *Driver) BackupsSupported() bool {
	_, r := d.backends["redroid"]
	_, e := d.backends["emulator"]
	return r || e
}

// backupBackend returns the redroid or emulator backend of device id.
func (d *Driver) backupBackend(ctx context.Context, id string) (backend, error) {
	for _, n := range []string{"redroid", "emulator"} {
		b, ok := d.backends[n]
		if !ok {
			continue
		}
		st, err := b.status(ctx, id)
		if err != nil {
			return nil, err
		}
		if st != nil {
			return b, nil
		}
	}
	return nil, errors.New("android: only redroid and emulator devices can be backed up")
}

// CreateBackup implements driver.Backuper.
func (d *Driver) CreateBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(string)) (int64, error) {
	be, err := d.backupBackend(ctx, spec.DeviceId)
	if err != nil {
		return 0, err
	}
	switch be := be.(type) {
	case *redroid:
		return 0, dirbackup.Create(ctx, be.docker, driver.DomainName(spec.DeviceId), be.dataDir(spec.DeviceId), b, progress)
	case *emulator:
		return 0, be.createBackup(spec.DeviceId, b, progress)
	}
	return 0, fmt.Errorf("android: %s devices can't be backed up", be.name())
}

// RestoreBackup implements driver.Backuper.
func (d *Driver) RestoreBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(string)) error {
	be, err := d.backupBackend(ctx, spec.DeviceId)
	if err != nil {
		return err
	}
	switch be := be.(type) {
	case *redroid:
		return dirbackup.Restore(ctx, be.docker, driver.DomainName(spec.DeviceId), be.dataDir(spec.DeviceId), b, progress)
	case *emulator:
		return be.restoreBackup(spec.DeviceId, b, progress)
	}
	return fmt.Errorf("android: %s devices can't be restored", be.name())
}

// DeleteBackup implements driver.Backuper (everything is in b.Dir).
func (d *Driver) DeleteBackup(context.Context, string, driver.Backup) error { return nil }

func avdBackupDir(b driver.Backup) string { return filepath.Join(b.Dir, "avd") }

// createBackup copies the AVD directory (config.ini and the qcow2 disk
// overlays). A running emulator's process group is stopped (SIGSTOP)
// during the copy, so the copy is consistent like after a power cut, and
// continued afterwards. The overlays reference the SDK's system image,
// which the agent never updates in place, so the backup is node-local.
func (e *emulator) createBackup(id string, b driver.Backup, progress func(string)) error {
	src := e.avdDir(id)
	if _, err := os.Stat(filepath.Join(src, "config.ini")); err != nil {
		return fmt.Errorf("device storage: %w", err)
	}
	if e.running(id) {
		p := e.pid(id)
		progress("Pausing device")
		// The marker lets a restarted agent resume an emulator it left
		// frozen (resumePaused), e.g. after a crash or kill mid-copy.
		marker := e.pausedMarker(id)
		if err := os.WriteFile(marker, []byte(strconv.Itoa(p)), 0o640); err != nil {
			return fmt.Errorf("pause device: %w", err)
		}
		if err := groupStop(p); err != nil {
			os.Remove(marker)
			return fmt.Errorf("pause device: %w", err)
		}
		defer func() {
			groupCont(p)
			os.Remove(marker)
		}()
	}
	total := fsutil.Usage(src)
	return fsutil.CopyTree(src, avdBackupDir(b), func(done int64) {
		if total > 0 {
			progress(fmt.Sprintf("Copying (%d%%)", min(done*100/total, 100)))
		}
	})
}

// restoreBackup powers the emulator off and replaces the AVD directory.
func (e *emulator) restoreBackup(id string, b driver.Backup, progress func(string)) error {
	src := avdBackupDir(b)
	if _, err := os.Stat(filepath.Join(src, "config.ini")); err != nil {
		return fmt.Errorf("backup data: %w", err)
	}
	if e.running(id) {
		progress("Stopping device")
		if err := e.kill(id); err != nil {
			return err
		}
	}
	total := fsutil.Usage(src)
	progress("Restoring")
	return fsutil.ReplaceTree(src, e.avdDir(id), func(done int64) {
		if total > 0 {
			progress(fmt.Sprintf("Restoring (%d%%)", min(done*100/total, 100)))
		}
	})
}
