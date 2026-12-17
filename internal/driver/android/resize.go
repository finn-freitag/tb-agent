package android

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

var _ driver.Resizer = (*Driver)(nil)

// ResizeCapabilities implements driver.Resizer: emulator devices get new
// vCPU/RAM values while stopped (config.ini hw.cpu.ncore / hw.ramSize,
// read at the next boot). Other backends can't be resized.
func (d *Driver) ResizeCapabilities() *agentv1.ResizeCapabilities {
	if _, ok := d.backends["emulator"]; !ok {
		return nil
	}
	return &agentv1.ResizeCapabilities{CpuRam: true}
}

func (d *Driver) emulatorDevice(ctx context.Context, id string) (*emulator, bool) {
	e, ok := d.backends["emulator"].(*emulator)
	if !ok {
		return nil, false
	}
	st, err := e.status(ctx, id)
	return e, err == nil && st != nil
}

// AppliedResources implements driver.Resizer (nil for non-emulator devices,
// which the core then leaves alone).
func (d *Driver) AppliedResources(ctx context.Context, id string) (*agentv1.Resources, error) {
	e, ok := d.emulatorDevice(ctx, id)
	if !ok {
		return nil, nil
	}
	cfg, err := readAVDConfig(filepath.Join(e.avdDir(id), "config.ini"))
	if err != nil {
		return nil, nil // still being created
	}
	r := &agentv1.Resources{}
	if v, err := strconv.Atoi(cfg["hw.cpu.ncore"]); err == nil {
		r.Vcpus = int32(v)
	}
	if v, err := strconv.ParseInt(strings.TrimSuffix(strings.ToUpper(cfg["hw.ramSize"]), "M"), 10, 64); err == nil {
		r.RamMb = v
	}
	if s := strings.ToUpper(cfg["disk.dataPartition.size"]); strings.HasSuffix(s, "G") {
		if v, err := strconv.ParseInt(strings.TrimSuffix(s, "G"), 10, 64); err == nil {
			r.StorageGb = v
		}
	}
	return r, nil
}

// Resize implements driver.Resizer.
func (d *Driver) Resize(ctx context.Context, spec *agentv1.DeviceSpec, req driver.ResizeRequest) error {
	e, ok := d.emulatorDevice(ctx, spec.DeviceId)
	if !ok {
		return errors.New("android: only emulator devices can be resized")
	}
	if req.Disk {
		return errors.New("android: the emulator's data partition can't be grown")
	}
	if !req.CPURAM {
		return nil
	}
	if req.Live || e.running(spec.DeviceId) {
		return errors.New("android: emulator devices are resized while stopped")
	}
	set := map[string]string{}
	res := spec.GetResources()
	if v := res.GetVcpus(); v > 0 {
		set["hw.cpu.ncore"] = strconv.Itoa(int(v))
	}
	if v := res.GetRamMb(); v > 0 {
		set["hw.ramSize"] = strconv.FormatInt(v, 10)
	}
	if len(set) == 0 {
		return nil
	}
	return setAVDConfig(filepath.Join(e.avdDir(spec.DeviceId), "config.ini"), set)
}
