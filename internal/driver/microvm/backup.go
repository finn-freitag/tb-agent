//go:build linux

package microvm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/driver/sysprep"
	"github.com/finn-freitag/tb-agent/internal/fsutil"
	"github.com/finn-freitag/tb-agent/internal/qimg"
)

// A microvm backup is the device's raw disk, its seed and meta.json
// (backend, boot mode, root device and the guest address the seed
// configured). That is self-contained: with the template's kernel or
// firmware it boots on any node with the same backend and arch. The VM is
// paused while its files are copied (crash consistent, like a power cut).

// BackupsSupported implements driver.Backuper.
func (d *Driver) BackupsSupported() bool { return true }

// BackupArtifactsSupported implements driver.ArtifactBackuper.
func (d *Driver) BackupArtifactsSupported() bool { return true }

// ArtifactBackend implements driver.ArtifactBackuper.
func (d *Driver) ArtifactBackend(spec *agentv1.DeviceSpec) string {
	if st, err := d.load(spec.GetDeviceId()); err == nil {
		return st.Backend
	}
	b, _ := d.resolveBackend(mergedParams(spec.GetTemplate().GetParams(), spec.GetParams()))
	return b
}

// pausedCopy runs fn while the device's VMM is paused (if it runs).
func (d *Driver) pausedCopy(ctx context.Context, st *state, progress func(string), fn func() error) error {
	dir := d.deviceDir(st.ID)
	if readPid(dir) != 0 {
		be := backendFor(st.Backend)
		progress("Pausing device")
		if err := be.pause(ctx, sockFile(dir)); err != nil {
			return fmt.Errorf("microvm: pause device: %w", err)
		}
		defer func() {
			if err := be.resume(context.WithoutCancel(ctx), sockFile(dir)); err != nil {
				progress("Could not resume device: " + err.Error())
			}
		}()
	}
	return fn()
}

// CreateBackup implements driver.Backuper.
func (d *Driver) CreateBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(string)) (int64, error) {
	st, err := d.load(spec.DeviceId)
	if err != nil {
		return 0, err
	}
	dir := d.deviceDir(st.ID)
	err = d.pausedCopy(ctx, st, progress, func() error {
		progress("Copying disk")
		if _, err := fsutil.CopyFile(filepath.Join(dir, diskName), filepath.Join(b.Dir, diskName)); err != nil {
			return err
		}
		if st.Seed == seedISO {
			if _, err := fsutil.CopyFile(filepath.Join(dir, seedName), filepath.Join(b.Dir, seedName)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	m, _ := json.Marshal(meta{Backend: st.Backend, Boot: st.Boot, Root: st.Root, Seed: st.Seed, Guest: st.Guest, MAC: st.MAC})
	return 0, os.WriteFile(filepath.Join(b.Dir, metaName), m, 0o600)
}

// RestoreBackup implements driver.Backuper.
func (d *Driver) RestoreBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(string)) error {
	st, err := d.load(spec.DeviceId)
	if err != nil {
		return err
	}
	progress("Powering off")
	if err := d.stop(ctx, st, false); err != nil {
		return err
	}
	return d.applyFiles(ctx, st, spec.GetHostname(), b.Dir, false, progress)
}

// DeleteBackup implements driver.Backuper (everything is in b.Dir).
func (d *Driver) DeleteBackup(context.Context, string, driver.Backup) error { return nil }

func readMeta(dir string) (*meta, error) {
	b, err := os.ReadFile(filepath.Join(dir, metaName))
	if err != nil {
		return nil, fmt.Errorf("microvm: backup metadata: %w", err)
	}
	m := &meta{}
	if err := json.Unmarshal(b, m); err != nil {
		return nil, fmt.Errorf("microvm: backup metadata: %w", err)
	}
	return m, nil
}

// applyFiles replaces the device's disk (and seed) with a backup's. The
// seed is kept if the guest was configured for this device's address, else
// a network-only seed (new cloud-init instance) re-addresses the guest.
// moveFiles may rename the files out of dir instead of copying them.
func (d *Driver) applyFiles(ctx context.Context, st *state, hostname, dir string, moveFiles bool, progress func(string)) error {
	m, err := readMeta(dir)
	if err != nil {
		return err
	}
	if m.Backend != st.Backend {
		return fmt.Errorf("microvm: the backup is a %s backup, the device uses %s", m.Backend, st.Backend)
	}
	dev := d.deviceDir(st.ID)
	if err := os.MkdirAll(dev, 0o750); err != nil {
		return err
	}
	progress("Restoring disk")
	disk := filepath.Join(dev, diskName)
	if err := placeFile(filepath.Join(dir, diskName), disk, moveFiles); err != nil {
		return fmt.Errorf("microvm: restore disk: %w", err)
	}
	st.Boot, st.Root, st.Seed = m.Boot, m.Root, m.Seed
	if st.Seed == "" {
		st.Seed = seedISO
	}
	sameNet := m.Guest == st.Guest && m.MAC == st.MAC
	switch {
	case st.Seed == seedNone:
	case sameNet && st.Seed == seedInject:
		// The seed is part of the disk and already has this address.
	case sameNet && fileExists(filepath.Join(dir, seedName)):
		if err := placeFile(filepath.Join(dir, seedName), filepath.Join(dev, seedName), moveFiles); err != nil {
			return err
		}
	default:
		progress("Configuring network")
		if hostname == "" {
			hostname = st.Hostname
		}
		instance := fmt.Sprintf("%s-restore-%d", st.ID, time.Now().Unix())
		if err := d.installSeed(ctx, st, netOnlySeed(st.ID, hostname, instance, d.netConfig(st))); err != nil {
			return err
		}
	}
	return d.save(st)
}

// placeFile moves (same filesystem) or sparse-copies src to dst, replacing it.
func placeFile(src, dst string, move bool) error {
	tmp := dst + ".new"
	_ = os.Remove(tmp)
	if move {
		if err := os.Rename(src, tmp); err == nil {
			return os.Rename(tmp, dst)
		}
	}
	if _, err := fsutil.CopyFile(src, tmp); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// ExportBackup implements driver.ArtifactBackuper.
func (d *Driver) ExportBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, staging string, progress func(string)) (*driver.BackupExport, error) {
	m, err := readMeta(b.Dir)
	if err != nil {
		return nil, err
	}
	_, virtual := diskSizes(filepath.Join(b.Dir, diskName))
	return &driver.BackupExport{
		Dir:          b.Dir,
		MinStorageGB: (virtual + 1<<30 - 1) >> 30,
		Params:       map[string]string{"boot": m.Boot, "root": m.Root, "seed": m.Seed},
	}, nil
}

// ImportBackup implements driver.ArtifactBackuper.
func (d *Driver) ImportBackup(ctx context.Context, spec *agentv1.DeviceSpec, dir string, info *agentv1.ArtifactInfo, progress func(string)) error {
	if st, err := d.load(spec.DeviceId); err == nil {
		progress("Powering off")
		if err := d.stop(ctx, st, false); err != nil {
			return err
		}
		return d.applyFiles(ctx, st, spec.GetHostname(), dir, true, progress)
	} else if !errors.Is(err, errNoDevice) {
		return err
	}
	id := spec.DeviceId
	params := mergedParams(spec.GetTemplate().GetParams(), spec.GetParams())
	backend, err := d.resolveBackend(params)
	if info.GetBackend() != "" {
		backend, err = info.GetBackend(), nil
		if _, lerr := lookPath(d.cfg.binary(backend)); lerr != nil {
			return fmt.Errorf("microvm: the backup needs %s: %w", backend, lerr)
		}
	}
	if err != nil {
		return err
	}
	m, err := readMeta(dir)
	if err != nil {
		return err
	}
	if m.Backend != backend {
		return fmt.Errorf("microvm: the backup is a %s backup, this device would use %s", m.Backend, backend)
	}
	plan := &bootPlan{Boot: m.Boot, Root: m.Root, Seed: m.Seed}
	policy, err := driver.NetworkPolicy(spec)
	if err != nil {
		return err
	}
	// The files must be bootable with what this node/template provides.
	if _, err := d.planBootFor(backend, m.Boot, params); err != nil {
		return err
	}
	st, release, err := d.newState(id, backend, plan, spec)
	if err != nil {
		return err
	}
	defer release()
	st.Offline = policy == driver.PolicyOffline
	devDir := d.deviceDir(id)
	_ = os.RemoveAll(devDir)
	if err := d.applyFiles(ctx, st, spec.GetHostname(), dir, true, progress); err != nil {
		_ = os.RemoveAll(devDir)
		return err
	}
	if err := growDisk(filepath.Join(devDir, diskName), spec.GetResources().GetStorageGb()); err != nil {
		_ = os.RemoveAll(devDir)
		return err
	}
	return nil
}

// planBootFor checks that a restored disk's boot mode can be served.
func (d *Driver) planBootFor(backend, boot string, params map[string]string) (*bootPlan, error) {
	p := mergedParams(params, map[string]string{"microvm.boot": boot})
	return d.planBoot(backend, p)
}

// ImageCaptureSupported implements driver.ImageCapturer.
func (d *Driver) ImageCaptureSupported() bool { return true }

// CaptureImage implements driver.ImageCapturer: the disk is copied (the VM
// paused meanwhile), converted into a compact qcow2 (raw if qemu-img is
// missing) and generalized with virt-sysprep when installed.
func (d *Driver) CaptureImage(ctx context.Context, spec *agentv1.DeviceSpec, c driver.ImageCapture, progress func(string)) (*driver.CapturedImage, error) {
	st, err := d.load(spec.DeviceId)
	if err != nil {
		return nil, err
	}
	copyPath := filepath.Join(c.Staging, "copy.raw")
	if c.Backup != nil {
		progress("Copying backup disk")
		if _, err := fsutil.CopyFile(filepath.Join(c.Backup.Dir, diskName), copyPath); err != nil {
			return nil, err
		}
	} else {
		err := d.pausedCopy(ctx, st, progress, func() error {
			progress("Copying disk")
			_, err := fsutil.CopyFile(filepath.Join(d.deviceDir(st.ID), diskName), copyPath)
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	defer os.Remove(copyPath)
	_, virtual := diskSizes(copyPath)
	out := &driver.CapturedImage{
		MinStorageGB: (virtual + 1<<30 - 1) >> 30,
		Backend:      st.Backend,
		Params:       map[string]string{"root": st.Root},
	}
	img, format := filepath.Join(c.Staging, "image.qcow2"), "qcow2"
	if _, err := lookPath("qemu-img"); err != nil {
		format, img = "raw", filepath.Join(c.Staging, "image.raw")
		if err := os.Rename(copyPath, img); err != nil {
			return nil, err
		}
	} else {
		progress("Converting disk")
		// The guest owns the disk: it may contain a qcow2 header naming any
		// host file, so the source format is always given.
		if err := qimg.Convert(ctx, "raw", "qcow2", copyPath, img); err != nil {
			return nil, fmt.Errorf("microvm: convert disk: %w", err)
		}
	}
	out.Path, out.Format = img, format
	if c.Generalize {
		progress("Generalizing")
		out.Generalized, out.Notes = sysprep.Generalize(ctx, img, format, "linux", spec.GetTemplate().GetDefaultUser())
	}
	return out, nil
}
