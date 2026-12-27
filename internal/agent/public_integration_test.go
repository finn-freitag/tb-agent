//go:build integration

// Real test of public addresses: a VM with a routed IPv4 address and IPv6 /64,
// reached from a "client on the internet" in a network namespace. Needs root:
//
//	go test -tags integration -c -o /tmp/agent.test ./internal/agent
//	sudo TB_IT_DATA_DIR=/some/dir /tmp/agent.test -test.run TestLibvirtPublic -test.v -test.timeout 40m
//
// TB_IT_IMAGE overrides the cloud image (e.g. to test another distribution).
package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"google.golang.org/protobuf/proto"

	"github.com/finn-freitag/tb-agent/internal/config"
	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/images"
	"github.com/finn-freitag/tb-agent/internal/licenses"
	"github.com/finn-freitag/tb-agent/internal/pubnet"
)

const (
	itNS      = "tb-it-client"
	itClient4 = "198.51.100.2"
	itClient6 = "2001:db8:ffff::2"
)

func itRun(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// itClientNet creates the client namespace, routed through this host.
func itClientNet(t *testing.T) {
	drop := func() {
		_ = exec.Command("ip", "netns", "del", itNS).Run()
		_ = exec.Command("ip", "link", "del", "tb-it-up").Run()
	}
	drop()
	t.Cleanup(drop)
	for _, c := range []string{
		"ip netns add " + itNS,
		"ip link add tb-it-up type veth peer name eth0 netns " + itNS,
		"ip addr add 198.51.100.1/24 dev tb-it-up",
		"ip -6 addr add 2001:db8:ffff::1/64 dev tb-it-up nodad",
		"ip link set tb-it-up up",
		"ip -n " + itNS + " addr add " + itClient4 + "/24 dev eth0",
		"ip -n " + itNS + " -6 addr add " + itClient6 + "/64 dev eth0 nodad",
		"ip -n " + itNS + " link set eth0 up",
		"ip -n " + itNS + " route add default via 198.51.100.1",
		"ip -n " + itNS + " -6 route add default via 2001:db8:ffff::1",
	} {
		itRun(t, strings.Fields(c)...)
	}
}

// itDial reports what the client reads from host:port ("" = no connection).
func itDial(host string, port int) string {
	out, _ := exec.Command("ip", "netns", "exec", itNS, "python3", "-c",
		`import socket,sys
s=socket.create_connection((sys.argv[1],int(sys.argv[2])),4)
s.settimeout(4)
if sys.argv[2]!="22": s.sendall(b"GET / HTTP/1.0\r\n\r\n")
print(s.recv(40).decode(errors="replace"), s.getpeername()[0])`, host, fmt.Sprint(port)).Output()
	return strings.TrimSpace(string(out))
}

func itPing(host string) bool {
	return exec.Command("ip", "netns", "exec", itNS, "ping", "-c", "2", "-W", "2", host).Run() == nil
}

func eventually(t *testing.T, what string, d time.Duration, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(d); ; time.Sleep(2 * time.Second) {
		if ok() {
			t.Log("ok: " + what)
			return
		}
		if time.Now().After(end) {
			t.Fatalf("failed: %s", what)
		}
	}
}

func TestLibvirtPublicAddresses(t *testing.T) {
	dataDir := os.Getenv("TB_IT_DATA_DIR")
	if dataDir == "" || os.Geteuid() != 0 {
		t.Skip("needs TB_IT_DATA_DIR and root")
	}
	image := os.Getenv("TB_IT_IMAGE")
	if image == "" {
		image = "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2"
	}
	itClientNet(t)
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	img, err := images.New(dataDir+"/images", log)
	if err != nil {
		t.Fatal(err)
	}
	lic, _ := licenses.New(map[string]config.LicensePool{}, t.TempDir())
	drv, err := driver.New("libvirt", driver.Env{NodeName: "it", DataDir: t.TempDir(), Images: img, Licenses: lic, Log: log}, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(log, map[string]driver.Driver{"libvirt": drv}, lic, newStore(t.TempDir()), NewForwarder("127.0.0.1", nil, log))
	m.public = pubnet.New(pubnet.Config{Enabled: true}, log)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.public.Supported(ctx); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 10)
	rand.Read(b)
	id, password := "it-"+hex.EncodeToString(b[:5]), hex.EncodeToString(b)
	port := freePort(t)
	any4, sshOnly := &agentv1.FirewallRule{Accept: true, Protocol: "icmp"},
		&agentv1.FirewallRule{Accept: true, Protocol: "tcp", PortFrom: 22, Sources: []string{itClient4, "2001:db8:ffff::/64"}}
	addr4 := func(a string) *agentv1.PublicAddress {
		return &agentv1.PublicAddress{Address: a, Prefix: a + "/32", SubnetBits: 24, Gateway: "203.0.113.1"}
	}
	v6 := &agentv1.PublicAddress{Address: "2001:db8:100:5::1", Prefix: "2001:db8:100:5::/64"}
	spec := &agentv1.DeviceSpec{
		DeviceId: id, Hostname: "tb-it-public", Driver: "libvirt", Revision: 1, Power: agentv1.PowerState_POWER_STATE_RUNNING,
		Template: &agentv1.TemplateSpec{Id: "it", Family: "linux", GuestProfile: "cloud-init", Readiness: "ssh", DefaultUser: "tossbox",
			Image: &agentv1.ImageSpec{Url: image, Format: "qcow2"}},
		Resources: &agentv1.Resources{Vcpus: 2, RamMb: 1024, StorageGb: 12},
		Services:  []*agentv1.ServiceSpec{{Name: "ssh", InternalPort: 22, PublicPort: port, Username: "tossbox", Password: password}},
		PublicNetwork: &agentv1.PublicNetwork{Addresses: []*agentv1.PublicAddress{addr4("203.0.113.5"), v6},
			Firewall: &agentv1.Firewall{Rules: []*agentv1.FirewallRule{any4, sshOnly}}},
	}
	t.Cleanup(func() {
		_ = drv.Destroy(context.Background(), id)
		_ = m.applyPublic(context.Background(), id, nil)
		_ = exec.Command("nft", "delete", "table", "inet", "tossbox_public").Run()
	})
	apply := func(change func(s *agentv1.DeviceSpec)) {
		spec = proto.Clone(spec).(*agentv1.DeviceSpec)
		spec.Revision++
		change(spec)
		m.Apply(spec)
	}
	guest := func(cmd string) string {
		t.Helper()
		var out string
		var err error
		for end := time.Now().Add(4 * time.Minute); time.Now().Before(end); time.Sleep(4 * time.Second) {
			if out, err = sshRun(fmt.Sprintf("127.0.0.1:%d", port), "tossbox", password, cmd); err == nil {
				return out
			}
		}
		t.Fatalf("%s: %v\n%s", cmd, err, out)
		return ""
	}
	running := func(s *agentv1.DeviceStatus) bool {
		return s.State == agentv1.DeviceState_DEVICE_STATE_RUNNING && s.Ready
	}
	m.Apply(spec)
	st := waitState(t, m, id, 20*time.Minute, running)
	if strings.HasPrefix(st.InternalIp, "203.") {
		t.Fatalf("internal ip is the public one: %s", st.InternalIp)
	}
	if pn := st.PublicNetwork; pn.GetRestartRequired() || pn.GetError() != "" || !slices.Equal(pn.GetAddresses(), []string{"203.0.113.5", "2001:db8:100:5::1"}) {
		t.Fatalf("status %v", pn)
	}
	t.Logf("guest:\n%s", guest("ip -br a; ip route; ip -6 route; ip route get "+itClient4+"; ip -6 route get "+itClient6))

	// Inbound, with the firewall.
	for _, a := range []string{"203.0.113.5", "2001:db8:100:5::1"} {
		eventually(t, "ping "+a, time.Minute, func() bool { return itPing(a) })
		eventually(t, "ssh banner from "+a, time.Minute, func() bool { return strings.HasPrefix(itDial(a, 22), "SSH-") })
	}
	// Outbound uses the public address (no NAT): the client sees it.
	if out := guest("ip route get " + itClient4); !strings.Contains(out, "src 203.0.113.5") {
		t.Fatalf("outbound IPv4 doesn't use the public address: %s", out)
	}
	if out := guest("ip -6 route get " + itClient6); !strings.Contains(out, "src 2001:db8:100:5::1") {
		t.Fatalf("outbound IPv6 doesn't use the public address: %s", out)
	}
	guest("ping -c2 -W2 " + itClient4 + " && ping -c2 -W2 " + itClient6)
	guest("command -v python3 && (nohup python3 -m http.server --bind :: 8080 >/dev/null 2>&1 </dev/null &) ; sleep 2")
	if got := itDial("203.0.113.5", 8080); got != "" {
		t.Fatalf("port 8080 should be closed, got %q", got)
	}
	// The node itself is off limits from the public address.
	if out := guest("timeout 5 bash -c '</dev/tcp/198.51.100.1/22' 2>&1 && echo OPEN || echo closed"); !strings.Contains(out, "closed") {
		t.Fatalf("guest reaches the node: %s", out)
	}
	// Firewall changes are live.
	apply(func(s *agentv1.DeviceSpec) {
		s.PublicNetwork.Firewall.Rules = append(s.PublicNetwork.Firewall.Rules, &agentv1.FirewallRule{Accept: true, Protocol: "tcp", PortFrom: 8000, PortTo: 8100})
	})
	for _, a := range []string{"203.0.113.5", "2001:db8:100:5::1"} {
		eventually(t, "port 8080 open on "+a, 30*time.Second, func() bool { return strings.HasPrefix(itDial(a, 8080), "HTTP/") })
	}
	if st := waitState(t, m, id, time.Minute, running); st.PublicNetwork.GetRestartRequired() {
		t.Fatal("firewall change wants a restart")
	}
	apply(func(s *agentv1.DeviceSpec) { s.PublicNetwork.Firewall.Rules = s.PublicNetwork.Firewall.Rules[:1] })
	eventually(t, "ssh closed again", 30*time.Second, func() bool { return itDial("203.0.113.5", 22) == "" })

	// Another IPv4 address: the old one is gone at once, the new one works
	// after a restart.
	apply(func(s *agentv1.DeviceSpec) {
		s.PublicNetwork.Addresses = []*agentv1.PublicAddress{addr4("203.0.113.77"), v6}
	})
	waitState(t, m, id, time.Minute, func(s *agentv1.DeviceStatus) bool {
		return s.PublicNetwork.GetRestartRequired() && slices.Equal(s.PublicNetwork.GetAddresses(), []string{"203.0.113.77", "2001:db8:100:5::1"})
	})
	if itPing("203.0.113.5") {
		t.Fatal("released address still answers")
	}
	restart := func() *agentv1.DeviceStatus {
		apply(func(s *agentv1.DeviceSpec) { s.Power = agentv1.PowerState_POWER_STATE_STOPPED })
		waitState(t, m, id, 3*time.Minute, func(s *agentv1.DeviceStatus) bool { return s.State == agentv1.DeviceState_DEVICE_STATE_STOPPED })
		apply(func(s *agentv1.DeviceSpec) { s.Power = agentv1.PowerState_POWER_STATE_RUNNING })
		return waitState(t, m, id, 5*time.Minute, running)
	}
	if st := restart(); st.PublicNetwork.GetRestartRequired() {
		t.Fatalf("still wants a restart: %v", st.PublicNetwork)
	}
	for _, a := range []string{"203.0.113.77", "2001:db8:100:5::1"} {
		eventually(t, "ping "+a+" after restart", time.Minute, func() bool { return itPing(a) })
	}

	// No addresses: back to the internal NIC only.
	apply(func(s *agentv1.DeviceSpec) { s.PublicNetwork = nil })
	waitState(t, m, id, time.Minute, func(s *agentv1.DeviceStatus) bool {
		return s.PublicNetwork.GetRestartRequired() && len(s.PublicNetwork.GetAddresses()) == 0
	})
	if st := restart(); st.PublicNetwork != nil {
		t.Fatalf("status without addresses: %v", st.PublicNetwork)
	}
	if out := guest("ip -br a; ip route"); strings.Contains(out, "203.0.113") || !strings.Contains(out, "default") {
		t.Fatalf("guest network after removing the addresses:\n%s", out)
	}
	m.Delete(id)
	waitGone(t, m, id, 3*time.Minute)
	assertNothingLeft(t, id)
	if out := itRun(t, "ip", "route", "show", "proto", pubnet.RouteProto) + itRun(t, "ip", "-6", "route", "show", "proto", pubnet.RouteProto); strings.TrimSpace(out) != "" {
		t.Fatalf("routes left: %s", out)
	}
}

// A device of an older agent gets its first address: cloud-init has to learn
// from the new seed that it may update the network, so it takes two restarts.
func TestLibvirtPublicAddressesOldDevice(t *testing.T) {
	dataDir := os.Getenv("TB_IT_DATA_DIR")
	if dataDir == "" || os.Geteuid() != 0 {
		t.Skip("needs TB_IT_DATA_DIR and root")
	}
	itClientNet(t)
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	img, err := images.New(dataDir+"/images", log)
	if err != nil {
		t.Fatal(err)
	}
	lic, _ := licenses.New(map[string]config.LicensePool{}, t.TempDir())
	drv, err := driver.New("libvirt", driver.Env{NodeName: "it", DataDir: t.TempDir(), Images: img, Licenses: lic, Log: log}, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(log, map[string]driver.Driver{"libvirt": drv}, lic, newStore(t.TempDir()), NewForwarder("127.0.0.1", nil, log))
	m.public = pubnet.New(pubnet.Config{Enabled: true}, log)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 10)
	rand.Read(b)
	id, password, port := "it-"+hex.EncodeToString(b[:5]), hex.EncodeToString(b), freePort(t)
	spec := &agentv1.DeviceSpec{
		DeviceId: id, Hostname: "tb-it-old", Driver: "libvirt", Revision: 1, Power: agentv1.PowerState_POWER_STATE_RUNNING,
		Template: &agentv1.TemplateSpec{Id: "it", Family: "linux", GuestProfile: "cloud-init", Readiness: "ssh", DefaultUser: "tossbox",
			Image: &agentv1.ImageSpec{Url: "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2", Format: "qcow2"}},
		Resources: &agentv1.Resources{Vcpus: 2, RamMb: 1024, StorageGb: 8},
		Services:  []*agentv1.ServiceSpec{{Name: "ssh", InternalPort: 22, PublicPort: port, Username: "tossbox", Password: password}},
	}
	t.Cleanup(func() {
		_ = drv.Destroy(context.Background(), id)
		_ = m.applyPublic(context.Background(), id, nil)
		_ = exec.Command("nft", "delete", "table", "inet", "tossbox_public").Run()
	})
	running := func(s *agentv1.DeviceStatus) bool {
		return s.State == agentv1.DeviceState_DEVICE_STATE_RUNNING && s.Ready
	}
	m.Apply(spec)
	waitState(t, m, id, 20*time.Minute, running)
	// Make it look like a device of an older agent.
	var out string
	eventually(t, "cloud-init done", 4*time.Minute, func() bool {
		out, err = sshRun(fmt.Sprintf("127.0.0.1:%d", port), "tossbox", password, `cloud-init status --wait >/dev/null; sudo python3 -c '
import yaml
p="/var/lib/cloud/instance/cloud-config.txt"
c=yaml.safe_load(open(p)); print("had", c.pop("updates",None)); open(p,"w").write("#cloud-config\n"+yaml.safe_dump(c))' && sync`)
		return err == nil
	})
	t.Log(out)
	itRun(t, "virsh", "-c", "qemu:///system", "metadata", "tb-"+id, "https://github.com/finn-freitag/tossbox/xmlns/device/v1", "--key", "tossbox",
		"--config", "--live", "--set", "<device id='"+id+"' hostname='tb-it-old' template='it' family='linux' cpu_cap='0'/>")
	apply := func(change func(s *agentv1.DeviceSpec)) {
		spec = proto.Clone(spec).(*agentv1.DeviceSpec)
		spec.Revision++
		change(spec)
		m.Apply(spec)
	}
	apply(func(s *agentv1.DeviceSpec) {
		s.PublicNetwork = &agentv1.PublicNetwork{Firewall: &agentv1.Firewall{DefaultAccept: true},
			Addresses: []*agentv1.PublicAddress{{Address: "203.0.113.9", Prefix: "203.0.113.9/32", SubnetBits: 24, Gateway: "203.0.113.1"}}}
	})
	waitState(t, m, id, time.Minute, func(s *agentv1.DeviceStatus) bool { return s.PublicNetwork.GetRestartRequired() })
	for i := 1; i <= 2; i++ {
		apply(func(s *agentv1.DeviceSpec) { s.Power = agentv1.PowerState_POWER_STATE_STOPPED })
		waitState(t, m, id, 3*time.Minute, func(s *agentv1.DeviceStatus) bool { return s.State == agentv1.DeviceState_DEVICE_STATE_STOPPED })
		apply(func(s *agentv1.DeviceSpec) { s.Power = agentv1.PowerState_POWER_STATE_RUNNING })
		st := waitState(t, m, id, 5*time.Minute, running)
		t.Logf("restart %d: %v, ping %v", i, st.PublicNetwork, itPing("203.0.113.9"))
		if st.PublicNetwork.GetRestartRequired() != (i == 1) {
			t.Fatalf("restart %d: %v", i, st.PublicNetwork)
		}
	}
	eventually(t, "ping", time.Minute, func() bool { return itPing("203.0.113.9") })
}
