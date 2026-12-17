package libvirt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	golibvirt "github.com/digitalocean/go-libvirt"
	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/fsutil"
	"github.com/finn-freitag/tb-agent/internal/qimg"
)

var (
	_ driver.Backuper         = (*Driver)(nil)
	_ driver.ArtifactBackuper = (*Driver)(nil)
)

// A backup holds everything needed to boot the VM again:
//
//	disk.qcow2   the device disk. Local backups store the overlay
//	             (tb-<device>.qcow2, only what changed compared to the shared
//	             base image); exported artifacts hold it flattened onto the
//	             base image (self-contained).
//	nvram.fd     the UEFI variable store (UEFI guests: boot entries, secure
//	             boot keys, BitLocker related variables)
//	tpm2/        the swtpm state of the emulated TPM 2.0 (BitLocker keys,
//	             Windows Hello, measured boot)
//	meta.json    firmware / machine / device model metadata (vmMeta)
//
// The disk goes through the libvirt storage API (the agent needs no access
// to the pool directory); NVRAM and TPM state are files libvirt keeps
// outside storage pools, so the agent reads and writes them directly
// (/var/lib/libvirt/qemu/nvram, swtpm_dir).

const (
	backupDisk  = "disk.qcow2"
	backupNVRAM = "nvram.fd"
	backupTPM   = "tpm2"
	backupMeta  = "meta.json"
)

// vmMeta describes how the VM boots (meta.json in backups).
type vmMeta struct {
	Version  int    `json:"version"`
	Arch     string `json:"arch"`    // libvirt arch: x86_64, aarch64
	Machine  string `json:"machine"` // generic machine type: q35, pc, virt
	Firmware string `json:"firmware"`
	TPM      bool   `json:"tpm,omitempty"`
	Family   string `json:"family,omitempty"`
	DiskBus  string `json:"disk_bus,omitempty"`
	NetModel string `json:"net_model,omitempty"`
	Video    string `json:"video,omitempty"`
	// VirtualSize of the disk in bytes.
	VirtualSize uint64 `json:"virtual_size"`
	// BasePath / BaseFormat: backing file of the overlay in local backups
	// ("" in exported, flattened backups).
	BasePath   string `json:"base_path,omitempty"`
	BaseFormat string `json:"base_format,omitempty"`
	// NVRAM / TPMState: the files are part of the backup.
	NVRAM    bool `json:"nvram,omitempty"`
	TPMState bool `json:"tpm_state,omitempty"`
}

const (
	fwBIOS       = "bios"
	fwUEFI       = "uefi"
	fwSecureBoot = "uefi-secureboot"
)

// params are the ArtifactInfo.params of backups and images.
func (m *vmMeta) params() map[string]string {
	p := map[string]string{"firmware": m.Firmware, "machine": m.Machine}
	if m.TPM {
		p["tpm"] = "2.0"
	}
	if m.DiskBus != "" {
		p["disk_bus"] = m.DiskBus
	}
	if m.NetModel != "" {
		p["net_model"] = m.NetModel
	}
	if m.Video != "" {
		p["video"] = m.Video
	}
	return p
}

func (m *vmMeta) minStorageGB() int64 { return int64((m.VirtualSize + 1<<30 - 1) >> 30) }

// genericMachine maps versioned machine types to their alias.
func genericMachine(m string) string {
	switch {
	case strings.HasPrefix(m, "pc-q35"):
		return "q35"
	case strings.HasPrefix(m, "pc-i440fx"), strings.HasPrefix(m, "pc-"):
		return "pc"
	case strings.HasPrefix(m, "virt"):
		return "virt"
	}
	return m
}

func metaFromDomain(ld *liveDomain) *vmMeta {
	m := &vmMeta{Version: 1, Arch: ld.OS.Type.Arch, Machine: genericMachine(ld.OS.Type.Machine), Firmware: fwBIOS, DiskBus: ld.DiskBus()}
	if ld.Metadata.Device != nil {
		m.Family = ld.Metadata.Device.Family
	}
	if ld.UEFI() {
		m.Firmware = fwUEFI
		if ld.SecureBoot() {
			m.Firmware = fwSecureBoot
		}
	}
	m.TPM = len(ld.Devices.TPMs) > 0
	if len(ld.Devices.Interfaces) > 0 {
		m.NetModel = ld.Devices.Interfaces[0].Model.Type
	}
	if len(ld.Devices.Video) > 0 {
		m.Video = ld.Devices.Video[0].Model.Type
	}
	return m
}

func readMeta(dir string) (*vmMeta, error) {
	b, err := os.ReadFile(filepath.Join(dir, backupMeta))
	if errors.Is(err, fs.ErrNotExist) {
		return &vmMeta{Version: 0}, nil // backup of an agent before v0.9: disk only
	}
	if err != nil {
		return nil, err
	}
	var m vmMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("libvirt: backup metadata: %w", err)
	}
	return &m, nil
}

func writeMeta(dir string, m *vmMeta) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, backupMeta), b, 0o600)
}

// BackupsSupported implements driver.Backuper.
func (d *Driver) BackupsSupported() bool { return true }

// BackupArtifactsSupported implements driver.ArtifactBackuper.
func (d *Driver) BackupArtifactsSupported() bool { return true }

// ArtifactBackend implements driver.ArtifactBackuper (no backends).
func (d *Driver) ArtifactBackend(*agentv1.DeviceSpec) string { return "" }

// domainInfo returns the domain and its parsed inactive XML.
func (d *Driver) domainInfo(lv *golibvirt.Libvirt, id string) (golibvirt.Domain, *liveDomain, error) {
	dom, err := lv.DomainLookupByName(driver.DomainName(id))
	if err != nil {
		return dom, nil, fmt.Errorf("libvirt: lookup domain: %w", err)
	}
	x, err := lv.DomainGetXMLDesc(dom, golibvirt.DomainXMLInactive)
	if err != nil {
		return dom, nil, err
	}
	ld, err := parseDomain(x)
	return dom, ld, err
}

func (d *Driver) tpmDir(uuid string) string { return filepath.Join(d.cfg.SwtpmDir, uuid, "tpm2") }

// copyState copies the disk overlay (through libvirt), the NVRAM and TPM
// state of a domain into dir and writes meta.json. A running VM is paused
// meanwhile (QEMU flushes all writes when pausing) and resumed after.
func (d *Driver) copyState(ctx context.Context, lv *golibvirt.Libvirt, id, dir string, progress func(string)) (*vmMeta, error) {
	dom, ld, err := d.domainInfo(lv, id)
	if err != nil {
		return nil, err
	}
	pool, err := lv.StoragePoolLookupByName(d.cfg.StoragePool)
	if err != nil {
		return nil, fmt.Errorf("libvirt: storage pool %q: %w", d.cfg.StoragePool, err)
	}
	vol, err := lv.StorageVolLookupByName(pool, diskName(id))
	if err != nil {
		return nil, fmt.Errorf("libvirt: device disk: %w", err)
	}
	meta := metaFromDomain(ld)
	if vx, err := lv.StorageVolGetXMLDesc(vol, 0); err == nil {
		meta.BasePath, meta.BaseFormat = parseBacking(vx)
	}
	if st, _, err := lv.DomainGetState(dom, 0); err == nil && golibvirt.DomainState(st) == golibvirt.DomainRunning {
		progress("Pausing device")
		if err := lv.DomainSuspend(dom); err != nil {
			return nil, fmt.Errorf("libvirt: pause: %w", err)
		}
		defer func() {
			if err := lv.DomainResume(dom); err != nil {
				d.log.Warn("cannot resume domain after copying it", "domain", dom.Name, "err", err)
			}
		}()
	}
	_, capacity, alloc, _ := lv.StorageVolGetInfo(vol)
	meta.VirtualSize = capacity
	if err := d.downloadVol(lv, vol, filepath.Join(dir, backupDisk), alloc, func(p int64) { progress(fmt.Sprintf("Copying disk (%d%%)", p)) }); err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if p := ld.NVRAMPath(); p != "" {
		if _, err := fsutil.CopyFile(p, filepath.Join(dir, backupNVRAM)); err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				return nil, fmt.Errorf("libvirt: copy UEFI variables %s (the agent needs access to libvirt's nvram directory): %w", p, err)
			}
			// Not created yet: the VM never booted. The template is used again.
		} else {
			meta.NVRAM = true
		}
	}
	if meta.TPM && ld.UUID != "" {
		src := d.tpmDir(ld.UUID)
		if _, err := os.Stat(src); err == nil {
			if err := copyRegularTree(src, filepath.Join(dir, backupTPM)); err != nil {
				return nil, fmt.Errorf("libvirt: copy TPM state %s (the agent needs access to swtpm_dir): %w", src, err)
			}
			meta.TPMState = true
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("libvirt: TPM state %s (the agent needs access to swtpm_dir): %w", src, err)
		}
	}
	return meta, writeMeta(dir, meta)
}

// parseBacking extracts the backing store of a volume XML.
func parseBacking(volXML string) (path, format string) {
	var v struct {
		Backing struct {
			Path   string `xml:"path"`
			Format struct {
				Type string `xml:"type,attr"`
			} `xml:"format"`
		} `xml:"backingStore"`
	}
	if err := xmlUnmarshal(volXML, &v); err != nil {
		return "", ""
	}
	return strings.TrimSpace(v.Backing.Path), v.Backing.Format.Type
}

// CreateBackup implements driver.Backuper.
func (d *Driver) CreateBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(string)) (int64, error) {
	lv, err := d.conn()
	if err != nil {
		return 0, err
	}
	_, err = d.copyState(ctx, lv, spec.DeviceId, b.Dir, progress)
	return 0, err
}

// RestoreBackup implements driver.Backuper.
func (d *Driver) RestoreBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(string)) error {
	return d.restoreInto(ctx, spec, b.Dir, progress)
}

// restoreInto powers an existing domain off and replaces its disk, NVRAM
// and TPM state with those in dir (a local backup or an extracted artifact).
func (d *Driver) restoreInto(ctx context.Context, spec *agentv1.DeviceSpec, dir string, progress func(string)) error {
	src := filepath.Join(dir, backupDisk)
	if _, err := os.Stat(src); err != nil {
		return fmt.Errorf("backup data: %w", err)
	}
	meta, err := readMeta(dir)
	if err != nil {
		return err
	}
	lv, err := d.conn()
	if err != nil {
		return err
	}
	dom, ld, err := d.domainInfo(lv, spec.DeviceId)
	if err != nil {
		return err
	}
	if st, _, err := lv.DomainGetState(dom, 0); err == nil && golibvirt.DomainState(st) != golibvirt.DomainShutoff {
		progress("Powering off")
		if err := lv.DomainDestroy(dom); err != nil && !golibvirt.IsNotFound(err) {
			return fmt.Errorf("libvirt: power off: %w", err)
		}
	}
	if err := d.uploadDisk(ctx, lv, spec, src, meta, progress); err != nil {
		return err
	}
	return d.restoreFirmwareState(ld, dir, meta)
}

// restoreFirmwareState writes the backup's NVRAM and TPM state for a
// (stopped) domain.
func (d *Driver) restoreFirmwareState(ld *liveDomain, dir string, meta *vmMeta) error {
	if meta.NVRAM {
		p := ld.NVRAMPath()
		if p == "" {
			if !ld.UEFI() {
				return errors.New("libvirt: the backup has UEFI variables, the device boots with BIOS")
			}
			if ld.Metadata.Device == nil {
				return errors.New("libvirt: domain without Tossbox metadata")
			}
			p = filepath.Join("/var/lib/libvirt/qemu/nvram", driver.DomainName(ld.Metadata.Device.ID)+"_VARS.fd")
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := replaceFile(filepath.Join(dir, backupNVRAM), p); err != nil {
			return fmt.Errorf("libvirt: restore UEFI variables to %s: %w", p, err)
		}
	}
	if meta.TPMState && ld.UUID != "" {
		dst := d.tpmDir(ld.UUID)
		uid, gid, ok := -1, -1, false
		if fi, err := os.Stat(dst); err == nil {
			uid, gid, ok = fileOwner(fi) // keep the owner libvirt gave it
		}
		if !ok {
			uid, gid, ok = lookupUser(d.cfg.SwtpmUser)
		}
		_ = os.RemoveAll(dst)
		if err := copyRegularTree(filepath.Join(dir, backupTPM), dst); err != nil {
			return fmt.Errorf("libvirt: restore TPM state to %s: %w", dst, err)
		}
		// swtpm runs unprivileged (libvirt's swtpm_user): it must own the
		// state, or it can't even take its lock.
		if ok {
			chownTree(filepath.Dir(dst), uid, gid)
		}
	}
	return nil
}

// checkDisk refuses a backup disk that refers to other host files: its
// qcow2 header must name no backing file (meta.BasePath: exactly the
// recorded base image) and no external data file. The backup directory can
// come from an artifact, i.e. from a stranger's machine.
func checkDisk(ctx context.Context, path string, meta *vmMeta) error {
	var err error
	if meta.BasePath != "" {
		_, err = qimg.CheckOverlay(ctx, path, meta.BasePath)
	} else {
		_, err = qimg.Check(ctx, path, "qcow2")
	}
	if err != nil {
		return fmt.Errorf("libvirt: backup disk: %w", err)
	}
	return nil
}

// uploadDisk replaces the device disk with a backup's disk.qcow2 and grows
// it to the spec's storage size if that is larger.
func (d *Driver) uploadDisk(ctx context.Context, lv *golibvirt.Libvirt, spec *agentv1.DeviceSpec, src string, meta *vmMeta, progress func(string)) error {
	fi, err := os.Stat(src)
	if err != nil {
		return err
	}
	if err := checkDisk(ctx, src, meta); err != nil {
		return err
	}
	if meta.BasePath != "" {
		// A local overlay: its base image must still be in the pool.
		if _, err := lv.StorageVolLookupByPath(meta.BasePath); err != nil {
			return fmt.Errorf("libvirt: the backup's base image %s is no longer in the storage pool", meta.BasePath)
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
	// uploadVolume replaces the volume with a new one of the backup's
	// size and streams the file into it.
	if _, err := d.uploadVolume(lv, pool, diskName(spec.DeviceId), "raw", fi.Size(), f, func(done int64) {
		progress(fmt.Sprintf("Restoring disk (%d%%)", done*100/max(fi.Size(), 1)))
	}); err != nil {
		return err
	}
	// The pool learns the real (qcow2) format of the uploaded file.
	if err := lv.StoragePoolRefresh(pool, 0); err != nil {
		return fmt.Errorf("libvirt: refresh storage pool: %w", err)
	}
	if want := uint64(spec.GetResources().GetStorageGb()) << 30; want > meta.VirtualSize && meta.VirtualSize > 0 {
		progress("Growing disk")
		if err := d.growVolume(lv, pool, spec.DeviceId, want); err != nil {
			return err
		}
	}
	return nil
}

// growVolume grows the (stopped) device disk to size bytes.
func (d *Driver) growVolume(lv *golibvirt.Libvirt, pool golibvirt.StoragePool, id string, size uint64) error {
	vol, err := lv.StorageVolLookupByName(pool, diskName(id))
	if err != nil {
		return err
	}
	if _, capacity, _, err := lv.StorageVolGetInfo(vol); err == nil && capacity >= size {
		return nil
	}
	// Only qcow2 volumes: resizing a qcow2 file libvirt took for raw
	// would truncate it.
	if vx, err := lv.StorageVolGetXMLDesc(vol, 0); err != nil || !strings.Contains(vx, "<format type='qcow2'/>") {
		return errors.New("libvirt: the device disk is not known as qcow2 to the storage pool; cannot grow it")
	}
	if err := lv.StorageVolResize(vol, size, 0); err != nil {
		return fmt.Errorf("libvirt: grow disk: %w", err)
	}
	return nil
}

// DeleteBackup implements driver.Backuper (everything is in b.Dir).
func (d *Driver) DeleteBackup(context.Context, string, driver.Backup) error { return nil }

// ExportBackup implements driver.ArtifactBackuper: the overlay is
// flattened onto its base image (inside the storage pool, with libvirt's
// volume clone), NVRAM, TPM state and metadata are linked in.
func (d *Driver) ExportBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, staging string, progress func(string)) (*driver.BackupExport, error) {
	meta, err := readMeta(b.Dir)
	if err != nil {
		return nil, err
	}
	if meta.Version == 0 {
		return nil, errors.New("libvirt: this backup was made by an older agent without firmware state; create a new backup to export it")
	}
	lv, err := d.conn()
	if err != nil {
		return nil, err
	}
	out := filepath.Join(staging, "data")
	if err := os.MkdirAll(out, 0o700); err != nil {
		return nil, err
	}
	if meta.BasePath != "" {
		if err := d.flatten(ctx, lv, spec.DeviceId, filepath.Join(b.Dir, backupDisk), meta, filepath.Join(out, backupDisk), progress); err != nil {
			return nil, err
		}
	} else if err := checkDisk(ctx, filepath.Join(b.Dir, backupDisk), meta); err != nil {
		return nil, err
	} else if err := linkOrCopy(filepath.Join(b.Dir, backupDisk), filepath.Join(out, backupDisk)); err != nil {
		return nil, err
	}
	if meta.NVRAM {
		if err := linkOrCopy(filepath.Join(b.Dir, backupNVRAM), filepath.Join(out, backupNVRAM)); err != nil {
			return nil, err
		}
	}
	if meta.TPMState {
		if err := copyRegularTree(filepath.Join(b.Dir, backupTPM), filepath.Join(out, backupTPM)); err != nil {
			return nil, err
		}
	}
	flat := *meta
	flat.BasePath, flat.BaseFormat = "", ""
	if err := writeMeta(out, &flat); err != nil {
		return nil, err
	}
	return &driver.BackupExport{Dir: out, MinStorageGB: meta.minStorageGB(), Params: meta.params()}, nil
}

// flatten produces a standalone qcow2 of an overlay file: the overlay is
// uploaded next to its base image as a temporary volume, cloned (libvirt
// runs qemu-img convert, which flattens the backing chain) and downloaded.
func (d *Driver) flatten(ctx context.Context, lv *golibvirt.Libvirt, id, overlay string, meta *vmMeta, dst string, progress func(string)) error {
	if err := checkDisk(ctx, overlay, meta); err != nil {
		return err
	}
	if _, err := lv.StorageVolLookupByPath(meta.BasePath); err != nil {
		return fmt.Errorf("libvirt: the base image %s is no longer in the storage pool", meta.BasePath)
	}
	pool, err := lv.StoragePoolLookupByName(d.cfg.StoragePool)
	if err != nil {
		return err
	}
	tmpOv := driver.DomainName(id) + "-xfer-overlay.qcow2"
	tmpFlat := driver.DomainName(id) + "-xfer-flat.qcow2"
	for _, n := range []string{tmpOv, tmpFlat} {
		if v, err := lv.StorageVolLookupByName(pool, n); err == nil {
			_ = lv.StorageVolDelete(v, 0)
		}
	}
	defer func() {
		for _, n := range []string{tmpOv, tmpFlat} {
			if v, err := lv.StorageVolLookupByName(pool, n); err == nil {
				_ = lv.StorageVolDelete(v, 0)
			}
		}
	}()
	progress("Preparing disk")
	ov, err := lv.StorageVolCreateXML(pool, volumeXML(tmpOv, meta.VirtualSize, "qcow2", meta.BasePath, meta.BaseFormat), 0)
	if err != nil {
		return fmt.Errorf("libvirt: create temporary volume: %w", err)
	}
	f, err := os.Open(overlay)
	if err != nil {
		return err
	}
	fi, _ := f.Stat()
	err = lv.StorageVolUpload(ov, f, 0, uint64(fi.Size()), 0)
	f.Close()
	if err != nil {
		return fmt.Errorf("libvirt: upload overlay: %w", err)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	progress("Flattening disk")
	flat, err := lv.StorageVolCreateXMLFrom(pool, volumeXML(tmpFlat, meta.VirtualSize, "qcow2", "", ""), ov, 0)
	if err != nil {
		return fmt.Errorf("libvirt: flatten disk: %w", err)
	}
	_, _, alloc, _ := lv.StorageVolGetInfo(flat)
	return d.downloadVol(lv, flat, dst, alloc, func(p int64) { progress(fmt.Sprintf("Copying disk (%d%%)", p)) })
}

// ImportBackup implements driver.ArtifactBackuper.
func (d *Driver) ImportBackup(ctx context.Context, spec *agentv1.DeviceSpec, dir string, info *agentv1.ArtifactInfo, progress func(string)) error {
	meta, err := readMeta(dir)
	if err != nil {
		return err
	}
	if meta.BasePath != "" {
		return errors.New("libvirt: the artifact's disk is not self-contained")
	}
	if meta.Arch != "" && meta.Arch != d.arch {
		return fmt.Errorf("libvirt: the backup is for %s guests, this node runs %s", meta.Arch, d.arch)
	}
	if err := checkDisk(ctx, filepath.Join(dir, backupDisk), meta); err != nil {
		return err
	}
	lv, err := d.conn()
	if err != nil {
		return err
	}
	if _, err := lv.DomainLookupByName(driver.DomainName(spec.DeviceId)); err == nil {
		return d.restoreInto(ctx, spec, dir, progress)
	} else if !golibvirt.IsNotFound(err) {
		return err
	}
	return d.createFromBackup(ctx, lv, spec, dir, meta, progress)
}

// createFromBackup defines a new domain around a backup's disk and
// firmware state: no template image, no seed ISO.
func (d *Driver) createFromBackup(ctx context.Context, lv *golibvirt.Libvirt, spec *agentv1.DeviceSpec, dir string, meta *vmMeta, progress func(string)) error {
	host, err := d.prepareHost(lv, spec)
	if err != nil {
		return err
	}
	if err := d.uploadDisk(ctx, lv, spec, filepath.Join(dir, backupDisk), meta, progress); err != nil {
		return err
	}
	pool, err := lv.StoragePoolLookupByName(d.cfg.StoragePool)
	if err != nil {
		return err
	}
	vol, err := lv.StorageVolLookupByName(pool, diskName(spec.DeviceId))
	if err != nil {
		return err
	}
	diskPath, err := lv.StorageVolGetPath(vol)
	if err != nil {
		return err
	}
	p := d.domainParams(spec, host, diskPath, "")
	applyMeta(&p, meta)
	if p.Windows && meta.Firmware != fwBIOS {
		// A product key (pool lease) belongs to the device, even if the
		// guest already has one activated from the backup.
		if _, err := d.env.Licenses.Resolve(spec.DeviceId, spec.GetLicense()); err != nil {
			return err
		}
	}
	domXML, err := renderDomain(p)
	if err != nil {
		return err
	}
	dom, err := lv.DomainDefineXML(domXML)
	if err != nil {
		return fmt.Errorf("libvirt: define domain: %w", err)
	}
	_, ld, err := d.domainInfo(lv, spec.DeviceId)
	if err != nil {
		return err
	}
	progress("Restoring firmware state")
	if err := d.restoreFirmwareState(ld, dir, meta); err != nil {
		return err
	}
	d.log.Info("device defined from backup", "device", spec.DeviceId, "domain", dom.Name, "firmware", meta.Firmware, "tpm", meta.TPMState)
	return ctx.Err()
}

// applyMeta makes the domain boot like the backed up one.
func applyMeta(p *domainParams, m *vmMeta) {
	if m.Version == 0 {
		return
	}
	if m.Machine != "" {
		p.Machine = m.Machine
	}
	p.EFI = m.Firmware != fwBIOS
	p.SecureBoot = m.Firmware == fwSecureBoot
	p.TPM = m.TPM
	if !p.EFI {
		p.Loader, p.NVRAMTemplate = "", ""
	}
	if m.DiskBus != "" {
		p.DiskBus = m.DiskBus
	}
	if m.NetModel != "" {
		p.NetModel = m.NetModel
	}
	if m.Video != "" && !p.VirGL {
		p.Video = m.Video
	}
}

// downloadVol downloads a pool volume into a local file.
func (d *Driver) downloadVol(lv *golibvirt.Libvirt, vol golibvirt.StorageVol, dst string, total uint64, progress func(pct int64)) error {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	w := &progressWriter{w: f, total: total, fn: progress}
	err = lv.StorageVolDownload(vol, w, 0, 0, 0)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(dst)
		return fmt.Errorf("libvirt: download disk: %w", err)
	}
	return nil
}

// copyRegularTree copies the regular files and directories below src.
func copyRegularTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		switch {
		case de.IsDir():
			return os.MkdirAll(target, 0o700)
		case de.Type().IsRegular():
			if strings.HasSuffix(de.Name(), ".lock") {
				return nil // swtpm's lock file
			}
			_, err := fsutil.CopyFile(p, target)
			return err
		}
		return nil
	})
}

func chownTree(dir string, uid, gid int) {
	_ = filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err == nil {
			_ = os.Lchown(p, uid, gid)
		}
		return nil
	})
}

// replaceFile copies src over dst atomically (same directory temp file).
func replaceFile(src, dst string) error {
	tmp := dst + ".tb-restore"
	if _, err := fsutil.CopyFile(src, tmp); err != nil {
		return err
	}
	if fi, err := os.Stat(dst); err == nil {
		if uid, gid, ok := fileOwner(fi); ok {
			_ = os.Chown(tmp, uid, gid)
		}
	}
	return os.Rename(tmp, dst)
}

// linkOrCopy hard links src to dst, or copies it across filesystems.
func linkOrCopy(src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	_, err := fsutil.CopyFile(src, dst)
	return err
}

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
