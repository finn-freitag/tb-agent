package dockerqemu

import (
	"context"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/driver/dirbackup"
)

var _ driver.Backuper = (*Driver)(nil)

// BackupsSupported implements driver.Backuper: a backup is a copy of the
// device directory (disk image, dockur storage, seed ISO).
func (d *Driver) BackupsSupported() bool { return true }

// CreateBackup implements driver.Backuper.
func (d *Driver) CreateBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(string)) (int64, error) {
	return 0, dirbackup.Create(ctx, d.docker, driver.DomainName(spec.DeviceId), d.deviceDir(spec.DeviceId), b, progress)
}

// RestoreBackup implements driver.Backuper.
func (d *Driver) RestoreBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(string)) error {
	return dirbackup.Restore(ctx, d.docker, driver.DomainName(spec.DeviceId), d.deviceDir(spec.DeviceId), b, progress)
}

// DeleteBackup implements driver.Backuper (everything is in b.Dir).
func (d *Driver) DeleteBackup(context.Context, string, driver.Backup) error { return nil }
