package libvirt

import (
	"strings"
	"testing"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/pubnet"
)

func publicSpec(family, profile string, addrs ...string) *agentv1.DeviceSpec {
	s := &agentv1.DeviceSpec{DeviceId: "dev1", Template: &agentv1.TemplateSpec{Family: family, GuestProfile: profile}, PublicNetwork: &agentv1.PublicNetwork{}}
	for _, a := range addrs {
		pa := &agentv1.PublicAddress{Address: a, Prefix: a + "/128"}
		if !strings.Contains(a, ":") {
			pa.Prefix, pa.SubnetBits, pa.Gateway = a+"/32", 24, "203.0.113.1"
		}
		s.PublicNetwork.Addresses = append(s.PublicNetwork.Addresses, pa)
	}
	return s
}

func TestPublicNICInDomain(t *testing.T) {
	spec := publicSpec("linux", "cloud-init", "203.0.113.5")
	p := domainParams{Name: "tb-dev1", DeviceID: "dev1", Network: "default", NetModel: "virtio", IsolatePorts: true,
		MAC: pubnet.MAC("dev1", "internal"), NetCfg: netCfgMode(spec)}
	p.setPublic(spec)
	x, err := renderDomain(p)
	if err != nil {
		t.Fatal(err)
	}
	ld, err := parseDomain(x)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(x, "<target dev='"+pubnet.TapName("dev1")+"'/>") || !ld.hasPublicNIC("dev1") || ld.internalMAC("dev1") != p.MAC {
		t.Fatalf("%s", x)
	}
	if md := ld.Metadata.Device; md.NetCfg != netCfgSeed || md.Net == "" || md.Net != wantNet(spec, netCfgSeed, p.MAC) {
		t.Fatalf("%+v", md)
	}
	// Moved devices keep the internal MAC and the network state.
	if m := metaFromDomain(ld); m.MAC != p.MAC || m.NetCfg != netCfgSeed || m.Net != p.Net {
		t.Fatalf("%+v", m)
	}
	// Without addresses nothing changes for the domain.
	p = domainParams{Name: "tb-dev1", DeviceID: "dev1", Network: "default"}
	p.setPublic(publicSpec("linux", "cloud-init"))
	if x, _ := renderDomain(p); strings.Contains(x, "ethernet") || p.Net != "" {
		t.Fatalf("%s", x)
	}
}

func TestWantNet(t *testing.T) {
	one, two := publicSpec("linux", "cloud-init", "203.0.113.5"), publicSpec("linux", "cloud-init", "203.0.113.5", "2001:db8::5")
	if wantNet(one, netCfgSeed, "m") == wantNet(two, netCfgSeed, "m") {
		t.Error("a new address needs a new guest config")
	}
	if wantNet(one, netCfgManual, "m") != wantNet(two, netCfgManual, "m") {
		t.Error("manually configured guests need no restart for another address")
	}
	fw := publicSpec("linux", "cloud-init", "203.0.113.5")
	fw.PublicNetwork.Firewall = &agentv1.Firewall{DefaultAccept: true}
	if wantNet(one, netCfgSeed, "m") != wantNet(fw, netCfgSeed, "m") {
		t.Error("firewall changes must not need a restart")
	}
	one.NetworkPolicy = "offline"
	if wantNet(one, netCfgSeed, "m") != "" {
		t.Error("offline devices have no public network")
	}
	for _, s := range []*agentv1.DeviceSpec{publicSpec("windows", "cloudbase-init"), publicSpec("bsd", "cloud-init"), publicSpec("chromeos", "none")} {
		if netCfgMode(s) != netCfgManual {
			t.Errorf("%v", s.Template)
		}
	}
}
