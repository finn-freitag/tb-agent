package libvirt

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	golibvirt "github.com/digitalocean/go-libvirt"
	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

var _ driver.Backuper = (*Driver)(nil)

// A backup is a copy of the device's overlay disk (tb-<device>.qcow2, which
// only holds what changed compared to the shared base image), downloaded
// through the libvirt API into the backup directory. Restoring uploads it
// back. UEFI variables and TPM state are not part of the backup.

const backupDisk = "disk.qcow2"

// BackupsSupported implements driver.Backuper.
func (d *Driver) BackupsSupported() bool { return true }

// CreateBackup implements driver.Backuper. A running VM is paused while its
// disk is copied (QEMU flushes all writes when pausing) and resumed after.
func (d *Driver) CreateBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(string)) (int64, error) {
	lv, err := d.conn()
	if err != nil {
		return 0, err
	}
	dom, err := lv.DomainLookupByName(driver.DomainName(spec.DeviceId))
	if err != nil {
		return 0, fmt.Errorf("libvirt: lookup domain: %w", err)
	}
	pool, err := lv.StoragePoolLookupByName(d.cfg.StoragePool)
	if err != nil {
		return 0, fmt.Errorf("libvirt: storage pool %q: %w", d.cfg.StoragePool, err)
	}
	vol, err := lv.StorageVolLookupByName(pool, diskName(spec.DeviceId))
	if err != nil {
		return 0, fmt.Errorf("libvirt: device disk: %w", err)
	}
	if st, _, err := lv.DomainGetState(dom, 0); err == nil && golibvirt.DomainState(st) == golibvirt.DomainRunning {
		progress("Pausing device")
		if err := lv.DomainSuspend(dom); err != nil {
			return 0, fmt.Errorf("libvirt: pause: %w", err)
		}
		defer func() {
			if err := lv.DomainResume(dom); err != nil {
				d.log.Warn("cannot resume domain after backup", "domain", dom.Name, "err", err)
			}
		}()
	}
	_, _, alloc, _ := lv.StorageVolGetInfo(vol)
	f, err := os.OpenFile(filepath.Join(b.Dir, backupDisk), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	w := &progressWriter{w: f, total: alloc, fn: func(p int64) { progress(fmt.Sprintf("Copying disk (%d%%)", p)) }}
	err = lv.StorageVolDownload(vol, w, 0, 0, 0)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, fmt.Errorf("libvirt: download disk: %w", err)
	}
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	return 0, nil
}

// RestoreBackup implements driver.Backuper.
func (d *Driver) RestoreBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(string)) error {
	src := filepath.Join(b.Dir, backupDisk)
	fi, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("backup data: %w", err)
	}
	lv, err := d.conn()
	if err != nil {
		return err
	}
	dom, err := lv.DomainLookupByName(driver.DomainName(spec.DeviceId))
	if err != nil {
		return fmt.Errorf("libvirt: lookup domain: %w", err)
	}
	if st, _, err := lv.DomainGetState(dom, 0); err == nil && golibvirt.DomainState(st) != golibvirt.DomainShutoff {
		progress("Powering off")
		if err := lv.DomainDestroy(dom); err != nil && !golibvirt.IsNotFound(err) {
			return fmt.Errorf("libvirt: power off: %w", err)
		}
	}
	pool, err := lv.StoragePoolLookupByName(d.cfg.StoragePool)
	if err != nil {
		return fmt.Errorf("libvirt: storage pool %q: %w", d.cfg.StoragePool, err)
	}
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	progress("Restoring disk")
	// uploadVolume replaces the overlay volume with a new one of the
	// backup's size and streams the backup into it.
	_, err = d.uploadVolume(lv, pool, diskName(spec.DeviceId), "raw", fi.Size(), f, func(done int64) {
		progress(fmt.Sprintf("Restoring disk (%d%%)", done*100/max(fi.Size(), 1)))
	})
	return err
}

// DeleteBackup implements driver.Backuper (everything is in b.Dir).
func (d *Driver) DeleteBackup(context.Context, string, driver.Backup) error { return nil }

type progressWriter struct {
	w     io.Writer
	n     int64
	total uint64
	last  time.Time
	fn    func(pct int64)
}

func (p *progressWriter) Write(b []byte) (int, error) {
	n, err := p.w.Write(b)
	p.n += int64(n)
	if p.total > 0 && time.Since(p.last) > 2*time.Second {
		p.last = time.Now()
		p.fn(min(p.n*100/int64(p.total), 99))
	}
	return n, err
}
