package agent

import (
	"context"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

// applyPublic applies the node side of a device's public addresses (nil spec
// = the device is gone). Problems are reported in DeviceStatus.public_network
// and retried by the public address manager; they don't fail the device.
func (m *Manager) applyPublic(ctx context.Context, id string, spec *agentv1.DeviceSpec) error {
	if m.public == nil {
		return nil
	}
	pn := spec.GetPublicNetwork()
	if spec.GetNetworkPolicy() == driver.PolicyOffline {
		pn = nil // "offline" wins; the dashboard rejects the combination
	}
	m.public.Set(id, pn)
	return m.public.Sync(ctx)
}

// publicState asks the driver for the guest side of the public addresses.
func publicState(ctx context.Context, drv driver.Driver, spec *agentv1.DeviceSpec) driver.PublicNetworkState {
	p, ok := drv.(driver.PublicNetworker)
	if !ok {
		if len(spec.GetPublicNetwork().GetAddresses()) > 0 {
			return driver.PublicNetworkState{ManualConfig: true, Message: "the " + drv.Name() + " driver can't give devices public addresses"}
		}
		return driver.PublicNetworkState{}
	}
	if spec == nil {
		return driver.PublicNetworkState{}
	}
	st, err := p.PublicNetworkState(ctx, spec)
	if err != nil {
		return driver.PublicNetworkState{} // e.g. not created yet
	}
	return st
}

// publicStatusLocked is DeviceStatus.public_network (nil = nothing to say).
func (m *Manager) publicStatusLocked(d *device) *agentv1.PublicNetworkStatus {
	if m.public == nil {
		return nil
	}
	held, err := m.public.Held(d.id)
	st := &agentv1.PublicNetworkStatus{Addresses: held, RestartRequired: d.publicState.RestartRequired}
	if len(d.spec.GetPublicNetwork().GetAddresses()) > 0 {
		st.ManualConfig, st.Message = d.publicState.ManualConfig, d.publicState.Message
	}
	if err != nil {
		st.Error = err.Error()
	}
	if len(st.Addresses) == 0 && !st.RestartRequired && !st.ManualConfig && st.Error == "" {
		return nil
	}
	return st
}
