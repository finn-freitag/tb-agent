package hyperv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

var (
	_ driver.Backuper         = (*Driver)(nil)
	_ driver.ArtifactBackuper = (*Driver)(nil)
	_ driver.ImageCapturer    = (*Driver)(nil)
	_ driver.Resizer          = (*Driver)(nil)
)

// A backup is a standalone dynamic VHDX of the system disk (a differencing
// disk is merged with its parent chain by Convert-VHD), so it is
// self-contained and exported as it is:
//
//	disk.vhdx   the system disk (running VMs: taken from a temporary
//	            checkpoint, so the VM keeps running)
//	meta.json   firmware settings needed to boot it again
//
// The UEFI variable store and the vTPM state live in Hyper-V's own VM
// configuration (vTPM secrets are bound to the host's key protector) and
// can't be exported; restored VMs keep those of the VM they are restored
// into, new VMs get fresh ones. A BitLocker protected Windows disk
// therefore needs its recovery key after a move to another host.
const (
	backupDisk = "disk.vhdx"
	backupMeta = "meta.json"
)

type backupMetaFile struct {
	Version     int    `json:"version"`
	Family      string `json:"family,omitempty"`
	SecureBoot  string `json:"secure_boot"`
	TPM         bool   `json:"tpm,omitempty"`
	VirtualSize int64  `json:"virtual_size"`
}

func (m backupMetaFile) params() map[string]string {
	p := map[string]string{"generation": "2", "secure_boot": m.SecureBoot}
	if m.TPM {
		p["tpm"] = "2.0"
	}
	if m.Family != "" {
		p["family"] = m.Family
	}
	return p
}

func (m backupMetaFile) minStorageGB() int64 { return (m.VirtualSize + 1<<30 - 1) >> 30 }

func readBackupMeta(dir string) (*backupMetaFile, error) {
	b, err := os.ReadFile(filepath.Join(dir, backupMeta))
	if err != nil {
		return nil, fmt.Errorf("hyperv: backup metadata: %w", err)
	}
	var m backupMetaFile
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("hyperv: backup metadata: %w", err)
	}
	return &m, nil
}

// BackupsSupported implements driver.Backuper.
func (d *Driver) BackupsSupported() bool { return true }

// BackupArtifactsSupported implements driver.ArtifactBackuper.
func (d *Driver) BackupArtifactsSupported() bool { return true }

// ArtifactBackend implements driver.ArtifactBackuper.
func (d *Driver) ArtifactBackend(*agentv1.DeviceSpec) string { return "" }

// snapshotDisk copies the VM's current disk state into dest (a standalone VHDX).
func (d *Driver) snapshotDisk(ctx context.Context, id, dest string) (int64, error) {
	vi, err := d.get(ctx, id)
	if err != nil {
		return 0, err
	}
	if vi == nil {
		return 0, fmt.Errorf("hyperv: VM %s not found", vmName(id))
	}
	out, err := d.run(ctx, scriptBackup, map[string]any{"name": vmName(id), "dest": dest})
	if err != nil {
		return 0, fmt.Errorf("hyperv: copy disk: %w", err)
	}
	return parseSize(out)
}

// CreateBackup implements driver.Backuper.
func (d *Driver) CreateBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(string)) (int64, error) {
	secureBoot, tpm, err := d.firmware(spec)
	if err != nil {
		return 0, err
	}
	progress("Copying disk")
	size, err := d.snapshotDisk(ctx, spec.GetDeviceId(), filepath.Join(b.Dir, backupDisk))
	if err != nil {
		return 0, err
	}
	mb, _ := json.Marshal(backupMetaFile{Version: 1, Family: spec.GetTemplate().GetFamily(), SecureBoot: secureBoot, TPM: tpm, VirtualSize: size})
	return 0, os.WriteFile(filepath.Join(b.Dir, backupMeta), mb, 0o644)
}

// RestoreBackup implements driver.Backuper.
func (d *Driver) RestoreBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(string)) error {
	return d.restoreInto(ctx, spec, b.Dir, progress)
}

func (d *Driver) restoreInto(ctx context.Context, spec *agentv1.DeviceSpec, dir string, progress func(string)) error {
	id := spec.GetDeviceId()
	if _, err := readBackupMeta(dir); err != nil {
		return err
	}
	progress("Restoring disk")
	if _, err := d.run(ctx, scriptRestore, map[string]any{
		"name": vmName(id), "src": filepath.Join(dir, backupDisk), "disk": d.diskPath(id),
		"sizeBytes": spec.GetResources().GetStorageGb() << 30,
	}); err != nil {
		return fmt.Errorf("hyperv: restore: %w", err)
	}
	return nil
}

// DeleteBackup implements driver.Backuper: everything is in b.Dir.
func (d *Driver) DeleteBackup(context.Context, string, driver.Backup) error { return nil }

// ExportBackup implements driver.ArtifactBackuper: the backup is already
// self-contained.
func (d *Driver) ExportBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, staging string, progress func(string)) (*driver.BackupExport, error) {
	m, err := readBackupMeta(b.Dir)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(b.Dir, backupDisk)); err != nil {
		return nil, fmt.Errorf("hyperv: backup disk: %w", err)
	}
	return &driver.BackupExport{Dir: b.Dir, MinStorageGB: m.minStorageGB(), Params: m.params()}, nil
}

// ImportBackup implements driver.ArtifactBackuper.
func (d *Driver) ImportBackup(ctx context.Context, spec *agentv1.DeviceSpec, dir string, info *agentv1.ArtifactInfo, progress func(string)) error {
	id := spec.GetDeviceId()
	if !idRe.MatchString(id) {
		return fmt.Errorf("hyperv: invalid device id %q", id)
	}
	if _, err := readBackupMeta(dir); err != nil {
		return err
	}
	vi, err := d.get(ctx, id)
	if err != nil {
		return err
	}
	if vi != nil {
		if _, ours := parseNotes(vi.Notes); !ours {
			return fmt.Errorf("hyperv: VM %s was not created by Tossbox", vi.Name)
		}
		return d.restoreInto(ctx, spec, dir, progress)
	}
	policy, err := driver.NetworkPolicy(spec)
	if err != nil {
		return err
	}
	secureBoot, tpm, err := d.firmware(spec)
	if err != nil {
		return err
	}
	if err := d.ensureSwitch(ctx); err != nil {
		return err
	}
	progress("Creating VM")
	if err := d.protectPath(); err != nil {
		return err
	}
	if err := os.MkdirAll(d.vmDir(id), 0o755); err != nil {
		return err
	}
	args := d.newCreateArgs(spec, secureBoot, tpm)
	args.ImportFrom = filepath.Join(dir, backupDisk)
	args.Notes = d.notes(spec, false)
	fail := func(e error) error {
		if derr := d.destroy(context.WithoutCancel(ctx), id); derr != nil {
			d.log.Warn("cleanup after failed import", "device", id, "err", derr)
		}
		return e
	}
	if _, err := d.run(ctx, scriptCreate, args); err != nil {
		return fail(fmt.Errorf("hyperv: create VM from backup: %w", err))
	}
	if err := d.applyPolicy(ctx, id, policy); err != nil {
		return fail(err)
	}
	if _, err := d.run(ctx, scriptSetNotes, map[string]any{"name": vmName(id), "notes": d.notes(spec, true)}); err != nil {
		return fail(fmt.Errorf("hyperv: mark VM: %w", err))
	}
	return nil
}

// ImageCaptureSupported implements driver.ImageCapturer.
func (d *Driver) ImageCaptureSupported() bool { return true }

// CaptureImage implements driver.ImageCapturer: the disk (or a backup's)
// becomes a standalone VHDX. Offline generalization is not available on a
// Windows host: Windows guests must be sysprepped in the guest, Linux
// guests keep their machine identity.
func (d *Driver) CaptureImage(ctx context.Context, spec *agentv1.DeviceSpec, c driver.ImageCapture, progress func(string)) (*driver.CapturedImage, error) {
	secureBoot, tpm, err := d.firmware(spec)
	if err != nil {
		return nil, err
	}
	dest := filepath.Join(c.Staging, "image.vhdx")
	var size int64
	progress("Copying disk")
	if c.Backup != nil {
		if _, err := readBackupMeta(c.Backup.Dir); err != nil {
			return nil, err
		}
		out, err := d.run(ctx, scriptCopy, map[string]any{"src": filepath.Join(c.Backup.Dir, backupDisk), "dest": dest})
		if err != nil {
			return nil, fmt.Errorf("hyperv: copy backup disk: %w", err)
		}
		if size, err = parseSize(out); err != nil {
			return nil, err
		}
	} else if size, err = d.snapshotDisk(ctx, spec.GetDeviceId(), dest); err != nil {
		return nil, err
	}
	meta := backupMetaFile{SecureBoot: secureBoot, TPM: tpm, Family: spec.GetTemplate().GetFamily(), VirtualSize: size}
	note := "not generalized: SSH host keys, machine-id and cloud-init state remain"
	if meta.Family == "windows" {
		note = "not generalized: run sysprep /generalize /oobe /shutdown in the guest before capturing; vTPM state and UEFI variables are not part of images"
	}
	return &driver.CapturedImage{
		Path: dest, Format: "vhdx", MinStorageGB: meta.minStorageGB(), Generalized: false,
		Notes: note, Params: meta.params(),
	}, ctx.Err()
}

// ResizeCapabilities implements driver.Resizer: vCPUs and RAM change while
// the VM is stopped; the VHDX grows offline and online (SCSI, Gen 2).
func (d *Driver) ResizeCapabilities() *agentv1.ResizeCapabilities {
	return &agentv1.ResizeCapabilities{CpuRam: true, Disk: true, DiskLive: true}
}

// AppliedResources implements driver.Resizer.
func (d *Driver) AppliedResources(ctx context.Context, deviceID string) (*agentv1.Resources, error) {
	vi, err := d.get(ctx, deviceID)
	if err != nil || vi == nil {
		return nil, err
	}
	m, _ := parseNotes(vi.Notes)
	return &agentv1.Resources{Vcpus: int32(vi.VCPUs), RamMb: vi.RAMMB, StorageGb: vi.Size >> 30, CpuCapPercent: m.CPUCap}, nil
}

// Resize implements driver.Resizer.
func (d *Driver) Resize(ctx context.Context, spec *agentv1.DeviceSpec, req driver.ResizeRequest) error {
	id := spec.GetDeviceId()
	vi, err := d.get(ctx, id)
	if err != nil {
		return err
	}
	if vi == nil {
		return errors.New("hyperv: VM not found")
	}
	if req.CPURAM && req.Live {
		return errors.New("hyperv: vCPUs and RAM can only change while the VM is stopped")
	}
	r := spec.GetResources()
	vcpus, ram := r.GetVcpus(), r.GetRamMb()
	if vcpus < 1 {
		vcpus = int32(vi.VCPUs)
	}
	if ram < 1 {
		ram = vi.RAMMB
	}
	_, err = d.run(ctx, scriptResize, map[string]any{
		"name": vmName(id), "cpuRam": req.CPURAM, "vcpus": vcpus, "ramBytes": ram << 20,
		"capMax": d.capMax(r.GetCpuCapPercent(), vcpus), "notes": d.notes(spec, true),
		"disk": req.Disk, "sizeBytes": r.GetStorageGb() << 30,
	})
	if err != nil {
		return fmt.Errorf("hyperv: resize: %w", err)
	}
	return nil
}
