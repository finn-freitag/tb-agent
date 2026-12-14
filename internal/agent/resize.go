package agent

import (
	"context"
	"fmt"
	"strings"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"google.golang.org/protobuf/proto"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

// Resize (protocol v0.9 section 6): the core compares spec.resources with
// what the device has, applies what the driver can apply in the device's
// current power state, and keeps the rest pending until the device is
// stopped. It never restarts a device to resize it.

const resizeTimeout = 10 * time.Minute

// resizeDiff describes what differs between spec and applied resources.
type resizeDiff struct {
	cpuRAM bool
	grow   bool
	shrink bool // storage below the current disk size: ignored
}

func diffResources(want, have *agentv1.Resources) resizeDiff {
	var d resizeDiff
	if (want.GetVcpus() > 0 && want.GetVcpus() != have.GetVcpus()) ||
		(want.GetRamMb() > 0 && want.GetRamMb() != have.GetRamMb()) ||
		want.GetCpuCapPercent() != have.GetCpuCapPercent() {
		d.cpuRAM = true
	}
	if s := want.GetStorageGb(); s > 0 {
		d.grow = s > have.GetStorageGb()
		d.shrink = s < have.GetStorageGb()
	}
	return d
}

// fillApplied completes what the driver could not tell from the spec.
func fillApplied(have, spec *agentv1.Resources) *agentv1.Resources {
	out := proto.Clone(have).(*agentv1.Resources)
	if out.Vcpus == 0 {
		out.Vcpus = spec.GetVcpus()
	}
	if out.RamMb == 0 {
		out.RamMb = spec.GetRamMb()
	}
	if out.StorageGb == 0 {
		out.StorageGb = spec.GetStorageGb()
	}
	out.Gpus = spec.GetGpus()
	return out
}

// resize applies resource changes. beforeStart: called before Ensure, only
// acts if the device is stopped and changes are pending (so pending changes
// land before the next start).
func (m *Manager) resize(ctx context.Context, d *device, drv driver.Driver, beforeStart bool) {
	m.mu.Lock()
	if d.spec == nil || d.deleting || (beforeStart && !d.resPending) || time.Now().Before(d.resizeRetryAt) {
		m.mu.Unlock()
		return
	}
	spec := proto.Clone(d.spec).(*agentv1.DeviceSpec)
	m.mu.Unlock()
	// The power state right now (the stored status may predate Ensure).
	cur, err := drv.Status(ctx, d.id)
	if err != nil || cur.GetState() == agentv1.DeviceState_DEVICE_STATE_DESTROYED {
		return
	}
	running := cur.GetState() != agentv1.DeviceState_DEVICE_STATE_STOPPED
	want := spec.GetResources()

	rz, ok := drv.(driver.Resizer)
	have := (*agentv1.Resources)(nil)
	if !ok {
		// The device keeps what it was created with.
		m.mu.Lock()
		if d.createdRes == nil {
			d.createdRes = proto.Clone(want).(*agentv1.Resources)
			m.persistLocked()
		}
		d.applied = proto.Clone(d.createdRes).(*agentv1.Resources)
		d.resPending, d.resizeErr = false, ""
		if diff := diffResources(want, d.createdRes); diff.cpuRAM || diff.grow || diff.shrink {
			d.resizeErr = "driver cannot resize"
		}
		m.setStatusLocked(d, m.statusLocked(d))
		m.mu.Unlock()
		return
	}
	caps := rz.ResizeCapabilities()
	rctx, cancel := context.WithTimeout(ctx, resizeTimeout)
	defer cancel()
	have, err = rz.AppliedResources(rctx, d.id)
	if err != nil || have == nil {
		if err != nil {
			m.log.Warn("cannot read applied resources", "device", d.id, "err", err)
		}
		return
	}
	have = fillApplied(have, want)
	diff := diffResources(want, have)
	if beforeStart && running {
		return
	}
	var errs []string
	pending := false
	req := driver.ResizeRequest{Live: running}
	if diff.cpuRAM {
		switch {
		case !caps.GetCpuRam():
			errs = append(errs, "driver cannot resize CPU/RAM")
		case running && !caps.GetCpuRamLive():
			pending = true
		default:
			req.CPURAM = true
		}
	}
	if diff.grow {
		switch {
		case !caps.GetDisk():
			errs = append(errs, "driver cannot grow storage")
		case running && !caps.GetDiskLive():
			pending = true
		default:
			req.Disk = true
		}
	}
	if diff.shrink {
		errs = append(errs, fmt.Sprintf("storage cannot shrink below %d GB", have.GetStorageGb()))
	}
	var retryAt time.Time
	if req.CPURAM || req.Disk {
		m.log.Info("resizing device", "device", d.id, "cpu_ram", req.CPURAM, "disk", req.Disk, "live", req.Live)
		if err := rz.Resize(rctx, spec, req); err != nil {
			m.log.Warn("resize failed", "device", d.id, "err", err)
			errs = append(errs, "resize failed: "+err.Error())
			pending = true // retried (live: at the next stop)
			retryAt = time.Now().Add(2 * time.Minute)
		}
		if h, err := rz.AppliedResources(rctx, d.id); err == nil && h != nil {
			have = fillApplied(h, want)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d.applied, d.resPending, d.resizeErr, d.resizeRetryAt = have, pending, strings.Join(errs, "; "), retryAt
	m.setStatusLocked(d, m.statusLocked(d))
}
