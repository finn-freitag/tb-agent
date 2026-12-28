package dockerqemu

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/dockerapi"
	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/driver/dirbackup"
	"github.com/finn-freitag/tb-agent/internal/driver/sysprep"
	"github.com/finn-freitag/tb-agent/internal/fsutil"
	"github.com/finn-freitag/tb-agent/internal/qimg"
)

var (
	_ driver.ArtifactBackuper = (*Driver)(nil)
	_ driver.Resizer          = (*Driver)(nil)
	_ driver.ImageCapturer    = (*Driver)(nil)
)

// Labels with the resources a container was created with.
const (
	labelVCPUs   = "tossbox.vcpus"
	labelRAM     = "tossbox.ram_mb"
	labelCPUCap  = "tossbox.cpu_cap"
	labelStorage = "tossbox.storage_gb"
)

// A docker-qemu backup is a copy of the whole device directory: the
// Windows storage dir of dockur (disk image, UEFI variables "windows.vars",
// ROM, MAC, version files) or the Linux boot disk plus its NoCloud seed.
// It is self-contained, so it is exported as is. (dockur keeps the vTPM
// state in the container's tmpfs, not in /storage: it isn't persistent
// even across container restarts, so there is nothing more to save.)

// BackupArtifactsSupported implements driver.ArtifactBackuper.
func (d *Driver) BackupArtifactsSupported() bool { return true }

// ArtifactBackend implements driver.ArtifactBackuper.
func (d *Driver) ArtifactBackend(*agentv1.DeviceSpec) string { return "" }

// ExportBackup implements driver.ArtifactBackuper.
func (d *Driver) ExportBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, staging string, progress func(string)) (*driver.BackupExport, error) {
	exp := &driver.BackupExport{Dir: b.Dir, Params: map[string]string{"family": spec.GetTemplate().GetFamily()}}
	files := filepath.Join(b.Dir, "files")
	if boot := bootFile(files); boot != "" {
		if size, err := virtualSize(ctx, boot); err == nil {
			exp.MinStorageGB = (size + 1<<30 - 1) >> 30
		}
	} else if s := spec.GetResources().GetStorageGb(); s > 0 {
		exp.MinStorageGB = s // dockur's data disk was created with DISK_SIZE
	}
	return exp, nil
}

// bootFile returns the Linux boot disk in a device dir copy ("" if none).
func bootFile(dir string) string {
	for _, ext := range []string{".qcow2", ".img", ".iso"} {
		p := filepath.Join(dir, "boot"+ext)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// virtualSize asks qemu-img for a disk's virtual size (as the format its
// extension says it has).
func virtualSize(ctx context.Context, p string) (int64, error) {
	if !have("qemu-img") {
		fi, err := os.Stat(p)
		if err != nil {
			return 0, err
		}
		return fi.Size(), nil
	}
	size, err := qimg.VirtualSize(ctx, p, bootFormat(p))
	return int64(size), err
}

// ImportBackup implements driver.ArtifactBackuper. A new device gets its
// directory from the artifact and a container planned from the spec; no
// image download, no seed, no Windows installation.
func (d *Driver) ImportBackup(ctx context.Context, spec *agentv1.DeviceSpec, dir string, info *agentv1.ArtifactInfo, progress func(string)) error {
	b := driver.Backup{ID: "artifact", Dir: dir}
	if err := checkBootDisk(ctx, bootFile(filepath.Join(dir, "files"))); err != nil {
		return err
	}
	cname := driver.DomainName(spec.DeviceId)
	if _, err := d.docker.InspectContainer(ctx, cname); err == nil {
		return dirbackup.Restore(ctx, d.docker, cname, d.deviceDir(spec.DeviceId), b, progress)
	} else if !errors.Is(err, dockerapi.ErrNotFound) {
		return err
	}
	id := spec.DeviceId
	var key string
	if spec.GetTemplate().GetFamily() == "windows" && d.env.Licenses != nil {
		k, err := d.env.Licenses.Resolve(id, spec.GetLicense())
		if err != nil {
			return fmt.Errorf("license: %w", err)
		}
		key = k
	}
	vf := ""
	if driver.WantsGPU(spec) && d.gpuMode() == "sriov" {
		var err error
		if vf, err = d.env.GPU.Acquire(id); err != nil {
			return err
		}
	}
	p, err := d.plan(spec, key, vf)
	if err != nil {
		return err
	}
	progress("Restoring device storage")
	devDir := d.deviceDir(id)
	_ = os.RemoveAll(devDir)
	if err := os.MkdirAll(filepath.Dir(devDir), 0o750); err != nil {
		return err
	}
	src := filepath.Join(dir, "files")
	if err := os.Rename(src, devDir); err != nil {
		if err := fsutil.CopyTree(src, devDir, nil); err != nil {
			return err
		}
	}
	if p.BootFile != "" {
		// plan() ran before the device dir existed and guessed the extension
		// from the image URL; the backup keeps the one detected from the
		// content (a cloud image *.img is usually qcow2).
		if f := bootFile(devDir); f != "" {
			p.setBootExt(d, filepath.Ext(f))
		}
		if _, err := os.Stat(p.BootFile); err != nil {
			return fmt.Errorf("docker-qemu: the backup has no %s (made from another template?)", filepath.Base(p.BootFile))
		}
		resizeDisk(ctx, p.BootFile, spec.GetResources().GetStorageGb())
	}
	progress("Pulling " + p.Image)
	if ok, _ := d.docker.ImageExists(ctx, p.Image); !ok {
		if err := d.docker.PullImage(ctx, p.Image, nil); err != nil {
			return err
		}
	}
	ensure := d.docker.EnsureNetwork
	if p.Offline {
		ensure = d.docker.EnsureOfflineNetwork
	}
	if err := ensure(ctx, p.Network); err != nil {
		return fmt.Errorf("network %s: %w", p.Network, err)
	}
	if _, err := d.docker.CreateContainer(ctx, driver.DomainName(id), p.Config); err != nil {
		return err
	}
	d.setMessage(id, "Booting")
	return nil
}

// ResizeCapabilities implements driver.Resizer: QEMU runs with the CPU/RAM
// it was started with, so changes need a stopped device (the container is
// recreated with the new values; dockur grows its data disk to DISK_SIZE
// at the next start, Linux boot disks are grown with qemu-img).
func (d *Driver) ResizeCapabilities() *agentv1.ResizeCapabilities {
	return &agentv1.ResizeCapabilities{CpuRam: true, Disk: true}
}

// AppliedResources implements driver.Resizer (from the container labels;
// containers created by older agents report nothing, i.e. the spec).
func (d *Driver) AppliedResources(ctx context.Context, id string) (*agentv1.Resources, error) {
	ci, err := d.docker.InspectContainer(ctx, driver.DomainName(id))
	if errors.Is(err, dockerapi.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	l := ci.Config.Labels
	num := func(k string) int64 { v, _ := strconv.ParseInt(l[k], 10, 64); return v }
	r := &agentv1.Resources{Vcpus: int32(num(labelVCPUs)), RamMb: num(labelRAM), CpuCapPercent: int32(num(labelCPUCap)), StorageGb: num(labelStorage)}
	if _, ok := l[labelCPUCap]; !ok {
		return &agentv1.Resources{}, nil
	}
	if boot := bootFile(d.deviceDir(id)); boot != "" && !strings.HasSuffix(boot, ".iso") {
		if size, err := virtualSize(ctx, boot); err == nil {
			r.StorageGb = size >> 30
		}
	}
	return r, nil
}

// Resize implements driver.Resizer (stopped devices only).
func (d *Driver) Resize(ctx context.Context, spec *agentv1.DeviceSpec, req driver.ResizeRequest) error {
	if req.Live {
		return errors.New("docker-qemu: devices can only be resized while stopped")
	}
	cname := driver.DomainName(spec.DeviceId)
	ci, err := d.docker.InspectContainer(ctx, cname)
	if err != nil {
		return err
	}
	if ci.State.Running {
		return errors.New("docker-qemu: the device is running")
	}
	if req.Disk {
		if boot := bootFile(d.deviceDir(spec.DeviceId)); boot != "" && !strings.HasSuffix(boot, ".iso") {
			if !have("qemu-img") {
				return errors.New("docker-qemu: growing a disk needs qemu-img on the node")
			}
			if err := qimg.Resize(ctx, bootFormat(boot), boot, spec.GetResources().GetStorageGb()); err != nil {
				return fmt.Errorf("docker-qemu: grow disk: %w", err)
			}
		}
	}
	// Recreate the container with the new environment and labels; the
	// device directory (all state) stays.
	var key, vf string
	if spec.GetTemplate().GetFamily() == "windows" && d.env.Licenses != nil {
		if key, err = d.env.Licenses.Resolve(spec.DeviceId, spec.GetLicense()); err != nil {
			return err
		}
	}
	if driver.WantsGPU(spec) && d.gpuMode() == "sriov" {
		if vf, err = d.env.GPU.Acquire(spec.DeviceId); err != nil {
			return err
		}
	}
	p, err := d.plan(spec, key, vf)
	if err != nil {
		return err
	}
	if err := d.docker.RemoveContainer(ctx, ci.ID); err != nil {
		return err
	}
	_, err = d.docker.CreateContainer(ctx, cname, p.Config)
	return err
}

// ImageCaptureSupported implements driver.ImageCapturer.
func (d *Driver) ImageCaptureSupported() bool { return have("qemu-img") }

// CaptureImage implements driver.ImageCapturer for Linux devices: the boot
// disk is copied (the container is paused meanwhile), converted into a
// compact qcow2 and generalized with virt-sysprep when installed.
func (d *Driver) CaptureImage(ctx context.Context, spec *agentv1.DeviceSpec, c driver.ImageCapture, progress func(string)) (*driver.CapturedImage, error) {
	if spec.GetTemplate().GetFamily() == "windows" {
		return nil, errors.New("docker-qemu: Windows devices can't be captured as images (dockur installs Windows itself; use a prepared storage instead)")
	}
	src := filepath.Join(c.Staging, "copy")
	if c.Backup != nil {
		src = filepath.Join(c.Backup.Dir, "files")
	} else {
		progress("Copying disk")
		if err := dirbackup.Create(ctx, d.docker, driver.DomainName(spec.DeviceId), d.deviceDir(spec.DeviceId), driver.Backup{Dir: src}, progress); err != nil {
			return nil, err
		}
		src = filepath.Join(src, "files")
		defer os.RemoveAll(filepath.Join(c.Staging, "copy"))
	}
	boot := bootFile(src)
	if boot == "" || strings.HasSuffix(boot, ".iso") {
		return nil, errors.New("docker-qemu: the device has no boot disk to capture")
	}
	img := filepath.Join(c.Staging, "image.qcow2")
	progress("Converting disk")
	// The source format comes from the file name, never from probing the
	// guest-controlled content (a raw disk may hold a qcow2 header that
	// names a host file).
	if err := checkBootDisk(ctx, boot); err != nil {
		return nil, err
	}
	if err := qimg.Convert(ctx, bootFormat(boot), "qcow2", boot, img); err != nil {
		return nil, fmt.Errorf("docker-qemu: convert disk: %w", err)
	}
	size, _ := virtualSize(ctx, img)
	out := &driver.CapturedImage{Path: img, Format: "qcow2", MinStorageGB: (size + 1<<30 - 1) >> 30}
	if c.Generalize {
		progress("Generalizing")
		out.Generalized, out.Notes = sysprep.Generalize(ctx, img, "qcow2", spec.GetTemplate().GetFamily(), spec.GetTemplate().GetDefaultUser())
	}
	return out, nil
}
