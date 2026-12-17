//go:build linux

package microvm

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

var (
	_ driver.Resizer          = (*Driver)(nil)
	_ driver.Backuper         = (*Driver)(nil)
	_ driver.ArtifactBackuper = (*Driver)(nil)
	_ driver.ImageCapturer    = (*Driver)(nil)
)

// ResizeCapabilities implements driver.Resizer. Both VMMs fix vCPUs and
// RAM at boot (Cloud Hypervisor could hotplug, but it is not wired up) and
// raw disks are grown offline, so every change waits for a stopped device.
func (d *Driver) ResizeCapabilities() *agentv1.ResizeCapabilities {
	return &agentv1.ResizeCapabilities{CpuRam: true, Disk: true}
}

// AppliedResources implements driver.Resizer.
func (d *Driver) AppliedResources(ctx context.Context, id string) (*agentv1.Resources, error) {
	st, err := d.load(id)
	if errors.Is(err, errNoDevice) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_, virtual := diskSizes(filepath.Join(d.deviceDir(id), diskName))
	return &agentv1.Resources{Vcpus: st.VCPUs, RamMb: st.RAMMB, CpuCapPercent: st.CPUCap, StorageGb: virtual >> 30}, nil
}

// Resize implements driver.Resizer.
func (d *Driver) Resize(ctx context.Context, spec *agentv1.DeviceSpec, req driver.ResizeRequest) error {
	if req.Live {
		return errors.New("microvm: devices can only be resized while stopped")
	}
	st, err := d.load(spec.DeviceId)
	if err != nil {
		return err
	}
	dir := d.deviceDir(st.ID)
	if readPid(dir) != 0 {
		return errors.New("microvm: the device is running")
	}
	res := spec.GetResources()
	if req.Disk {
		if err := growDisk(filepath.Join(dir, diskName), res.GetStorageGb()); err != nil {
			return fmt.Errorf("microvm: grow disk: %w", err)
		}
	}
	if req.CPURAM {
		if res.GetVcpus() > 0 {
			st.VCPUs = res.GetVcpus()
		}
		if res.GetRamMb() > 0 {
			st.RAMMB = res.GetRamMb()
		}
		st.CPUCap = res.GetCpuCapPercent()
		return d.save(st)
	}
	return nil
}
