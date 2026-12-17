package proxmox

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

var _ driver.Resizer = (*Driver)(nil)

// ResizeCapabilities implements driver.Resizer: vCPUs, RAM and CPU cap
// change in the VM config while stopped (live hotplug needs NUMA and
// hotplug settings the guest must support, so it is not offered); disks
// grow live and offline (PUT .../resize).
func (d *Driver) ResizeCapabilities() *agentv1.ResizeCapabilities {
	return &agentv1.ResizeCapabilities{CpuRam: true, Disk: true, DiskLive: true}
}

// diskKeys are the config keys a Tossbox VM's system disk can have.
var diskKeys = []string{"scsi0", "virtio0", "sata0", "ide0"}

// systemDisk returns the config key of the VM's disk.
func systemDisk(c map[string]any) string {
	for _, k := range diskKeys {
		if v := cfgString(c, k); v != "" && !strings.Contains(v, "media=cdrom") {
			return k
		}
	}
	return ""
}

// AppliedResources implements driver.Resizer (GET .../config).
func (d *Driver) AppliedResources(ctx context.Context, deviceID string) (*agentv1.Resources, error) {
	vm, err := d.find(ctx, deviceID, false)
	if err != nil || vm == nil {
		return nil, err
	}
	c, err := d.vmConfig(ctx, vm)
	if err != nil {
		if notFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return d.applied(ctx, vm, c), nil
}

func (d *Driver) applied(ctx context.Context, vm *vmRef, c map[string]any) *agentv1.Resources {
	sockets := max(cfgFloat(c, "sockets"), 1)
	r := &agentv1.Resources{Vcpus: int32(max(cfgFloat(c, "cores"), 1) * sockets), RamMb: int64(cfgFloat(c, "memory"))}
	if v := cfgFloat(c, "vcpus"); v > 0 {
		r.Vcpus = int32(v)
	}
	if lim := cfgFloat(c, "cpulimit"); lim > 0 {
		r.CpuCapPercent = int32(math.Round(lim / d.nodeCores(ctx, vm.Node) * 100))
	}
	if k := systemDisk(c); k != "" {
		r.StorageGb = int64(diskSizeGB(cfgString(c, k)))
	}
	return r
}

// Resize implements driver.Resizer.
func (d *Driver) Resize(ctx context.Context, spec *agentv1.DeviceSpec, req driver.ResizeRequest) error {
	vm, err := d.find(ctx, spec.DeviceId, true)
	if err != nil {
		return err
	}
	if vm == nil {
		return errors.New("proxmox: VM not found")
	}
	c, err := d.vmConfig(ctx, vm)
	if err != nil {
		return err
	}
	res := spec.GetResources()
	var errs []string
	if req.CPURAM {
		if req.Live {
			errs = append(errs, "vCPUs and RAM can only change while the VM is stopped")
		} else {
			cur := d.applied(ctx, vm, c)
			f := url.Values{}
			if v := res.GetVcpus(); v > 0 && v != cur.Vcpus {
				f.Set("sockets", "1")
				f.Set("cores", strconv.Itoa(int(v)))
			}
			if v := res.GetRamMb(); v > 0 && v != cur.RamMb {
				f.Set("memory", strconv.FormatInt(v, 10))
			}
			if res.GetCpuCapPercent() != cur.CpuCapPercent {
				if lim := cpuLimit(res.GetCpuCapPercent(), d.nodeCores(ctx, vm.Node)); lim != "" {
					f.Set("cpulimit", lim)
				} else {
					f.Set("delete", "cpulimit")
				}
			}
			if len(f) > 0 {
				// PUT /nodes/{node}/qemu/{vmid}/config (synchronous)
				if err := d.api.do(ctx, http.MethodPut, vm.path("/config"), f, nil); err != nil {
					errs = append(errs, fmt.Sprintf("set cpu/ram: %v", err))
				}
			}
		}
	}
	if req.Disk && res.GetStorageGb() > 0 {
		k := systemDisk(c)
		if k == "" {
			errs = append(errs, "the VM has no disk")
		} else if err := d.growDisk(ctx, vm, k, res.GetStorageGb()); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}
