package libvirt

import (
	"context"
	"errors"
	"fmt"
	"strings"

	golibvirt "github.com/digitalocean/go-libvirt"
	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

var _ driver.Resizer = (*Driver)(nil)

// ResizeCapabilities implements driver.Resizer. vCPUs/RAM change in the
// domain config while stopped; live only with live_resize (domains then
// have vCPU and balloon headroom). Disks grow offline (qemu-img resize
// through the storage pool) and live (block resize; the guest sees the new
// size immediately, cloud-init growpart extends the partition at boot).
func (d *Driver) ResizeCapabilities() *agentv1.ResizeCapabilities {
	return &agentv1.ResizeCapabilities{CpuRam: true, CpuRamLive: d.cfg.LiveResize, Disk: true, DiskLive: true}
}

// AppliedResources implements driver.Resizer.
func (d *Driver) AppliedResources(ctx context.Context, deviceID string) (*agentv1.Resources, error) {
	lv, err := d.conn()
	if err != nil {
		return nil, err
	}
	_, ld, err := d.domainInfo(lv, deviceID)
	if err != nil {
		if errors.Is(err, errNoDomain) || golibvirt.IsNotFound(errors.Unwrap(err)) {
			return nil, nil
		}
		return nil, err
	}
	r := appliedFromDomain(ld)
	if pool, err := lv.StoragePoolLookupByName(d.cfg.StoragePool); err == nil {
		if vol, err := lv.StorageVolLookupByName(pool, diskName(deviceID)); err == nil {
			if _, capacity, _, err := lv.StorageVolGetInfo(vol); err == nil {
				r.StorageGb = int64(capacity >> 30)
			}
		}
	}
	return r, nil
}

var errNoDomain = errors.New("libvirt: no such domain")

func appliedFromDomain(ld *liveDomain) *agentv1.Resources {
	r := &agentv1.Resources{Vcpus: ld.VCPU.Value, RamMb: mib(ld.CurrentMemory.Unit, ld.CurrentMemory.Value)}
	if ld.VCPU.Current > 0 {
		r.Vcpus = ld.VCPU.Current
	}
	if r.RamMb == 0 {
		r.RamMb = mib(ld.Memory.Unit, ld.Memory.Value)
	}
	if ld.Metadata.Device != nil {
		r.CpuCapPercent = ld.Metadata.Device.CPUCap
	}
	return r
}

// Resize implements driver.Resizer.
func (d *Driver) Resize(ctx context.Context, spec *agentv1.DeviceSpec, req driver.ResizeRequest) error {
	lv, err := d.conn()
	if err != nil {
		return err
	}
	dom, ld, err := d.domainInfo(lv, spec.DeviceId)
	if err != nil {
		return err
	}
	res := spec.GetResources()
	var errs []string
	if req.CPURAM {
		if err := d.resizeCPURAM(lv, dom, ld, res, req.Live); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if req.Disk && res.GetStorageGb() > 0 {
		size := uint64(res.GetStorageGb()) << 30
		if req.Live {
			target := "vda"
			for _, dk := range ld.Devices.Disks {
				if dk.Device == "disk" || dk.Device == "" {
					target = dk.Target.Dev
					break
				}
			}
			if err := lv.DomainBlockResize(dom, target, size, golibvirt.DomainBlockResizeBytes); err != nil {
				errs = append(errs, "grow disk: "+err.Error())
			}
		} else {
			pool, err := lv.StoragePoolLookupByName(d.cfg.StoragePool)
			if err == nil {
				err = d.growVolume(lv, pool, spec.DeviceId, size)
			}
			if err != nil {
				errs = append(errs, err.Error())
			}
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func setDeviceMeta(lv *golibvirt.Libvirt, dom golibvirt.Domain, md *deviceMeta, flags golibvirt.DomainModificationImpact) error {
	if err := lv.DomainSetMetadata(dom, int32(golibvirt.DomainMetadataElement), golibvirt.OptString{md.element()}, golibvirt.OptString{"tossbox"}, golibvirt.OptString{metadataNS}, flags); err != nil {
		return fmt.Errorf("set metadata: %w", err)
	}
	return nil
}

func (d *Driver) resizeCPURAM(lv *golibvirt.Libvirt, dom golibvirt.Domain, ld *liveDomain, res *agentv1.Resources, live bool) error {
	cur := appliedFromDomain(ld)
	maxVCPUs := max(ld.VCPU.Value, ld.VCPU.Current)
	maxMem := mib(ld.Memory.Unit, ld.Memory.Value)
	vcpus, mem := res.GetVcpus(), res.GetRamMb()
	if live {
		if vcpus > maxVCPUs {
			return fmt.Errorf("%d vCPUs exceed the %d the running VM can hotplug", vcpus, maxVCPUs)
		}
		if mem > maxMem {
			return fmt.Errorf("%d MB RAM exceed the %d MB the running VM can balloon to", mem, maxMem)
		}
	}
	flags := uint32(golibvirt.DomainAffectConfig)
	if live {
		flags |= uint32(golibvirt.DomainAffectLive)
	}
	if vcpus > 0 && vcpus != cur.Vcpus {
		if !live {
			// Maximum: the new count, or the configured headroom.
			want := vcpus
			if d.cfg.LiveResize {
				want = max(vcpus, min(int32(d.cfg.MaxVCPUs), maxVCPUs, vcpus*4), maxVCPUs)
			}
			if err := lv.DomainSetVcpusFlags(dom, uint32(want), uint32(golibvirt.DomainVCPUConfig|golibvirt.DomainVCPUMaximum)); err != nil {
				return fmt.Errorf("set max vcpus: %w", err)
			}
		}
		if err := lv.DomainSetVcpusFlags(dom, uint32(vcpus), flags); err != nil {
			return fmt.Errorf("set vcpus: %w", err)
		}
	}
	if mem > 0 && mem != cur.RamMb {
		if !live {
			want := mem
			if d.cfg.LiveResize {
				want = max(mem, d.cfg.MaxRAMMB)
			}
			if err := lv.DomainSetMemoryFlags(dom, uint64(want)<<10, uint32(golibvirt.DomainMemConfig|golibvirt.DomainMemMaximum)); err != nil {
				return fmt.Errorf("set max memory: %w", err)
			}
		}
		if err := lv.DomainSetMemoryFlags(dom, uint64(mem)<<10, flags); err != nil {
			return fmt.Errorf("set memory: %w", err)
		}
	}
	if res.GetCpuCapPercent() != cur.CpuCapPercent {
		quota := cpuQuota(res.GetCpuCapPercent())
		if quota == 0 {
			quota = -1 // unlimited
		}
		params := []golibvirt.TypedParam{
			{Field: "global_period", Value: *golibvirt.NewTypedParamValueUllong(100000)},
			{Field: "global_quota", Value: *golibvirt.NewTypedParamValueLlong(quota)},
		}
		if err := lv.DomainSetSchedulerParametersFlags(dom, params, flags); err != nil {
			return fmt.Errorf("set cpu cap: %w", err)
		}
		if ld.Metadata.Device != nil {
			md := *ld.Metadata.Device
			md.CPUCap = res.GetCpuCapPercent()
			if err := setDeviceMeta(lv, dom, &md, golibvirt.DomainModificationImpact(flags)); err != nil {
				return err
			}
		}
	}
	return nil
}
