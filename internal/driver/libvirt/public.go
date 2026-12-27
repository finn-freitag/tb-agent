package libvirt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"

	golibvirt "github.com/digitalocean/go-libvirt"
	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/cloudinit"
	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/pubnet"
)

var _ driver.PublicNetworker = (*Driver)(nil)

// Public addresses: the VM gets a second NIC (interface type "ethernet":
// libvirt creates the TAP when the VM starts, internal/pubnet routes to it).
// Linux guests with cloud-init are configured by the seed's network-config,
// which cloud-init applies on every boot: to change addresses, the seed is
// rewritten while the VM is stopped. Other guests are configured by the user.

const (
	netCfgSeed   = "seed"
	netCfgManual = "manual"
	// netManual is deviceMeta.Net of a manually configured guest with a
	// public NIC (its addresses don't matter to the domain).
	netManual = "nic"
	// netLearning is deviceMeta.Net of a device of an older agent between
	// its two restarts (see updatePublicNetwork).
	netLearning = "learning"
)

func publicNICXML(tap, mac, model string) string {
	return fmt.Sprintf("<interface type='ethernet'><mac address='%s'/><target dev='%s'/><model type='%s'/></interface>", x(mac), x(tap), x(model))
}

// netCfgMode is how the agent configures the network of a new device.
func netCfgMode(spec *agentv1.DeviceSpec) string {
	t := spec.GetTemplate()
	if t.GetFamily() == "linux" && (t.GetGuestProfile() == "cloud-init" || t.GetGuestProfile() == "") {
		return netCfgSeed
	}
	return netCfgManual
}

func hasPublic(spec *agentv1.DeviceSpec) bool {
	return len(spec.GetPublicNetwork().GetAddresses()) > 0 && spec.GetNetworkPolicy() != driver.PolicyOffline
}

// guestNetwork is the network-config of a cloud-init guest whose internal
// NIC has the given MAC (nil = the guest needs none).
func guestNetwork(spec *agentv1.DeviceSpec, mac string) []byte {
	if !hasPublic(spec) || netCfgMode(spec) != netCfgSeed {
		return nil
	}
	nic := &cloudinit.PublicNIC{MAC: pubnet.MAC(spec.DeviceId, "public")}
	for _, a := range spec.GetPublicNetwork().GetAddresses() {
		ip, err := netip.ParseAddr(a.GetAddress())
		if err != nil {
			continue // reported by pubnet
		}
		if ip.Is4() {
			nic.Addresses = append(nic.Addresses, fmt.Sprintf("%s/%d", ip, a.GetSubnetBits()))
			if nic.Gateway4 == "" {
				nic.Gateway4 = a.GetGateway()
			}
			continue
		}
		bits := 128
		if p, err := netip.ParsePrefix(a.GetPrefix()); err == nil {
			bits = p.Bits()
		}
		nic.Addresses = append(nic.Addresses, fmt.Sprintf("%s/%d", ip, bits))
		nic.Gateway6 = pubnet.Gateway6
	}
	if len(nic.Addresses) == 0 {
		return nil
	}
	return cloudinit.NetworkConfig(mac, nic)
}

// wantNet is the deviceMeta.Net a device with this spec should have.
func wantNet(spec *agentv1.DeviceSpec, netCfg, mac string) string {
	if !hasPublic(spec) {
		return ""
	}
	if netCfg == netCfgManual {
		return netManual
	}
	h := sha256.Sum256(guestNetwork(spec, mac))
	return hex.EncodeToString(h[:8])
}

// setPublic adds the public NIC to a new domain and records its config.
func (p *domainParams) setPublic(spec *agentv1.DeviceSpec) {
	p.Net = wantNet(spec, p.NetCfg, p.MAC)
	if hasPublic(spec) {
		p.PublicMAC, p.PublicTap = pubnet.MAC(spec.DeviceId, "public"), pubnet.TapName(spec.DeviceId)
	}
}

func (d *liveDomain) internalMAC(id string) string {
	pub := pubnet.MAC(id, "public")
	for _, i := range d.Devices.Interfaces {
		if !strings.EqualFold(i.MAC.Address, pub) {
			return i.MAC.Address
		}
	}
	return ""
}

func (d *liveDomain) hasPublicNIC(id string) bool {
	pub := pubnet.MAC(id, "public")
	for _, i := range d.Devices.Interfaces {
		if strings.EqualFold(i.MAC.Address, pub) {
			return true
		}
	}
	return false
}

// updatePublicNetwork converges a stopped domain to spec.public_network: the
// public NIC and the network-config in the seed.
func (d *Driver) updatePublicNetwork(lv *golibvirt.Libvirt, dom golibvirt.Domain, spec *agentv1.DeviceSpec) error {
	id := spec.DeviceId
	_, ld, err := d.domainInfo(lv, id)
	if err != nil {
		return err
	}
	if ld.Metadata.Device == nil {
		return nil
	}
	md := *ld.Metadata.Device
	mac := ld.internalMAC(id)
	want, has := hasPublic(spec), ld.hasPublicNIC(id)
	if md.Net == wantNet(spec, md.NetCfg, mac) && want == has {
		return nil
	}
	if md.NetCfg == "" {
		// Created by an older agent.
		md.NetCfg = netCfgMode(spec)
		if md.NetCfg == netCfgSeed {
			// Its cloud-init only configures the network on the first boot. On
			// this start it learns from the seed's user-data that it may update
			// it on later ones; NIC and addresses follow at the next start.
			// (With a network-config in the seed, cloud-init would already
			// rename the NICs, which the guest's old config doesn't match.)
			if err := d.rewriteSeed(lv, dom, ld, spec, nil); err != nil {
				return err
			}
			md.Net = netLearning
			if err := setDeviceMeta(lv, dom, &md, golibvirt.DomainAffectConfig); err != nil {
				return fmt.Errorf("libvirt: %w", err)
			}
			return nil
		}
	}
	cfgOnly := golibvirt.DomainDeviceModifyConfig
	if want != has {
		model := "virtio"
		if len(ld.Devices.Interfaces) > 0 && ld.Devices.Interfaces[0].Model.Type != "" {
			model = ld.Devices.Interfaces[0].Model.Type
		}
		nic := publicNICXML(pubnet.TapName(id), pubnet.MAC(id, "public"), model)
		if want {
			err = lv.DomainAttachDeviceFlags(dom, nic, uint32(cfgOnly))
		} else {
			err = lv.DomainDetachDeviceFlags(dom, nic, uint32(cfgOnly))
		}
		if err != nil {
			return fmt.Errorf("libvirt: change the public network interface: %w", err)
		}
	}
	if md.NetCfg == netCfgSeed {
		network := guestNetwork(spec, mac)
		if network == nil && md.Net != "" && md.Net != netLearning {
			// Take the addresses away again: only the DHCP NIC is left.
			network = cloudinit.NetworkConfig(mac, nil)
		}
		if err := d.rewriteSeed(lv, dom, ld, spec, network); err != nil {
			return err
		}
	}
	md.Net = wantNet(spec, md.NetCfg, mac)
	if err := setDeviceMeta(lv, dom, &md, golibvirt.DomainAffectConfig); err != nil {
		return fmt.Errorf("libvirt: %w", err)
	}
	d.log.Info("public network updated", "device", id, "addresses", len(spec.GetPublicNetwork().GetAddresses()), "guest_config", md.NetCfg)
	return nil
}

// rewriteSeed replaces the seed ISO of a stopped domain; a domain without
// one (moved from another node) gets a CD-ROM drive for it.
func (d *Driver) rewriteSeed(lv *golibvirt.Libvirt, dom golibvirt.Domain, ld *liveDomain, spec *agentv1.DeviceSpec, network []byte) error {
	pool, err := lv.StoragePoolLookupByName(d.cfg.StoragePool)
	if err != nil {
		return fmt.Errorf("libvirt: storage pool %q: %w", d.cfg.StoragePool, err)
	}
	vf := ""
	if driver.WantsGPU(spec) && d.cfg.GPU == "sriov" && d.env.GPU != nil {
		if vf, err = d.env.GPU.Acquire(spec.DeviceId); err != nil {
			return err
		}
	}
	path, err := d.uploadSeed(lv, pool, spec, "", vf, network)
	if err != nil {
		return err
	}
	for _, dk := range ld.Devices.Disks {
		if dk.Device == "cdrom" && dk.Source.File == path {
			return nil
		}
	}
	bus := "sata"
	if d.arch == "aarch64" {
		bus = "scsi"
	}
	cd := fmt.Sprintf("<disk type='file' device='cdrom'><driver name='qemu' type='raw'/><source file='%s'/><target dev='sdz' bus='%s'/><readonly/></disk>", x(path), bus)
	if err := lv.DomainAttachDeviceFlags(dom, cd, uint32(golibvirt.DomainDeviceModifyConfig)); err != nil {
		return fmt.Errorf("libvirt: attach seed: %w", err)
	}
	return nil
}

// PublicNetworkSupported implements driver.PublicNetworker: TAPs need the
// system libvirt daemon of this host.
func (d *Driver) PublicNetworkSupported() bool { return d.cfg.URI == string(golibvirt.QEMUSystem) }

// PublicNetworkState implements driver.PublicNetworker.
func (d *Driver) PublicNetworkState(ctx context.Context, spec *agentv1.DeviceSpec) (driver.PublicNetworkState, error) {
	var st driver.PublicNetworkState
	lv, err := d.conn()
	if err != nil {
		return st, err
	}
	dom, ld, err := d.domainInfo(lv, spec.DeviceId)
	if err != nil || ld.Metadata.Device == nil {
		return st, err
	}
	md := ld.Metadata.Device
	mode := md.NetCfg
	if mode == "" {
		mode = netCfgMode(spec)
	}
	if hasPublic(spec) && mode == netCfgManual {
		st.ManualConfig = true
		if netCfgMode(spec) == netCfgSeed {
			st.Message = "the device was restored from a backup of another device: configure the addresses in the guest"
		} else {
			st.Message = "the agent can't configure this operating system: set the addresses in the guest"
		}
	}
	state, _, err := lv.DomainGetState(dom, 0)
	if err != nil {
		return st, err
	}
	if golibvirt.DomainState(state) != golibvirt.DomainShutoff {
		st.RestartRequired = md.Net != wantNet(spec, mode, ld.internalMAC(spec.DeviceId))
		if st.RestartRequired && (md.NetCfg == "" || md.Net == netLearning) && mode == netCfgSeed && st.Message == "" {
			st.Message = "the device was created by an older agent: it needs two restarts until it uses the addresses"
			if md.Net == netLearning {
				st.Message = "one more restart is needed until the device uses the addresses"
			}
		}
	}
	return st, nil
}
