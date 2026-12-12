package android

import (
	"context"
	"fmt"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/driver/dirbackup"
)

var _ driver.Backuper = (*Driver)(nil)

// BackupsSupported implements driver.Backuper: redroid devices (a copy of
// their /data directory). Cuttlefish devices can't be backed up.
func (d *Driver) BackupsSupported() bool { _, ok := d.backends["redroid"]; return ok }

func (d *Driver) redroidFor(ctx context.Context, id string) (*redroid, error) {
	r, ok := d.backends["redroid"].(*redroid)
	if !ok {
		return nil, fmt.Errorf("android: backups need the redroid backend")
	}
	st, err := r.status(ctx, id)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, fmt.Errorf("android: only redroid devices can be backed up")
	}
	return r, nil
}

// CreateBackup implements driver.Backuper.
func (d *Driver) CreateBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(string)) (int64, error) {
	r, err := d.redroidFor(ctx, spec.DeviceId)
	if err != nil {
		return 0, err
	}
	return 0, dirbackup.Create(ctx, r.docker, driver.DomainName(spec.DeviceId), r.dataDir(spec.DeviceId), b, progress)
}

// RestoreBackup implements driver.Backuper.
func (d *Driver) RestoreBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(string)) error {
	r, err := d.redroidFor(ctx, spec.DeviceId)
	if err != nil {
		return err
	}
	return dirbackup.Restore(ctx, r.docker, driver.DomainName(spec.DeviceId), r.dataDir(spec.DeviceId), b, progress)
}

// DeleteBackup implements driver.Backuper (everything is in b.Dir).
func (d *Driver) DeleteBackup(context.Context, string, driver.Backup) error { return nil }
