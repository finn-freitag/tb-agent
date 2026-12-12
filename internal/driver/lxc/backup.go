package lxc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

var _ driver.Backuper = (*Driver)(nil)

// Backups are Incus snapshots of the instance (named tb-backup-<id>); they
// are stored in the instance's storage pool and deleted with the instance.
func snapshotName(backupID string) string { return "tb-backup-" + backupID }

// BackupsSupported implements driver.Backuper.
func (d *Driver) BackupsSupported() bool { return true }

func (d *Driver) snapshotPath(deviceID, backupID string) string {
	return "/1.0/instances/" + url.PathEscape(driver.DomainName(deviceID)) + "/snapshots/" + url.PathEscape(snapshotName(backupID))
}

// CreateBackup implements driver.Backuper. A running instance is frozen
// while the snapshot is taken (storage pools without native snapshots copy
// the root filesystem).
func (d *Driver) CreateBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(string)) (int64, error) {
	iname := driver.DomainName(spec.DeviceId)
	inst, err := d.incus.get(ctx, iname)
	if err != nil {
		return 0, err
	}
	// Leftover of an interrupted attempt.
	if err := d.DeleteBackup(ctx, spec.DeviceId, b); err != nil {
		return 0, err
	}
	if strings.EqualFold(inst.Status, "Running") {
		progress("Freezing device")
		if err := d.incus.setState(ctx, iname, "freeze", 30, false); err != nil {
			return 0, fmt.Errorf("freeze: %w", err)
		}
		defer func() {
			if err := d.incus.setState(context.WithoutCancel(ctx), iname, "unfreeze", 30, false); err != nil {
				d.log().Warn("cannot unfreeze instance after backup", "instance", iname, "err", err)
			}
		}()
	}
	progress("Taking snapshot")
	r, err := d.incus.do(ctx, http.MethodPost, "/1.0/instances/"+url.PathEscape(iname)+"/snapshots", nil,
		map[string]any{"name": snapshotName(b.ID), "stateful": false})
	if err != nil {
		return 0, err
	}
	if err := d.incus.wait(ctx, r); err != nil {
		return 0, err
	}
	// Size of the snapshot (-1 / missing when the pool can't tell).
	var size int64
	if r, err := d.incus.do(ctx, http.MethodGet, d.snapshotPath(spec.DeviceId, b.ID), nil, nil); err == nil {
		var s struct {
			Size int64 `json:"size"`
		}
		if json.Unmarshal(r.Metadata, &s) == nil && s.Size > 0 {
			size = s.Size
		}
	}
	return size, nil
}

// RestoreBackup implements driver.Backuper.
func (d *Driver) RestoreBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(string)) error {
	iname := driver.DomainName(spec.DeviceId)
	inst, err := d.incus.get(ctx, iname)
	if err != nil {
		return err
	}
	if strings.EqualFold(inst.Status, "Frozen") {
		_ = d.incus.setState(ctx, iname, "unfreeze", 30, false)
	}
	if !strings.EqualFold(inst.Status, "Stopped") {
		progress("Powering off")
		if err := d.incus.setState(ctx, iname, "stop", 0, true); err != nil {
			return fmt.Errorf("power off: %w", err)
		}
	}
	progress("Restoring snapshot")
	r, err := d.incus.do(ctx, http.MethodPut, "/1.0/instances/"+url.PathEscape(iname), nil, map[string]any{"restore": snapshotName(b.ID)})
	if errors.Is(err, errNotFound) {
		return errors.New("the backup's snapshot no longer exists")
	}
	if err != nil {
		return err
	}
	return d.incus.wait(ctx, r)
}

// DeleteBackup implements driver.Backuper.
func (d *Driver) DeleteBackup(ctx context.Context, deviceID string, b driver.Backup) error {
	r, err := d.incus.do(ctx, http.MethodDelete, d.snapshotPath(deviceID, b.ID), nil, nil)
	if errors.Is(err, errNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return d.incus.wait(ctx, r)
}
