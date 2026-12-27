//go:build integration

// Runs the manager in a network namespace that acts as the node. Needs root:
//
//	go test -tags integration -c -o /tmp/pubnet.test ./internal/pubnet
//	sudo ip netns add tbnode && sudo ip netns exec tbnode /tmp/pubnet.test -test.v -test.run Netns; sudo ip netns del tbnode
package pubnet

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
)

func sh(t *testing.T, cmd string) string {
	t.Helper()
	out, err := exec.Command("sh", "-ec", cmd).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", cmd, err, out)
	}
	return string(out)
}

func ok(cmd string) bool { return exec.Command("sh", "-c", cmd).Run() == nil }

func TestNetns(t *testing.T) {
	if os.Geteuid() != 0 || strings.TrimSpace(sh(t, "ip netns identify $$")) == "" {
		t.Skip("run as root in a network namespace")
	}
	spaces := []string{"tbt-inet", "tbt-a", "tbt-b", "tbt-tun"}
	clean := func() {
		for _, n := range spaces {
			_ = exec.Command("ip", "netns", "del", n).Run()
		}
	}
	clean()
	t.Cleanup(clean)
	a, b := TapName("a"), TapName("b")
	sh(t, `ip link set lo up
for n in tbt-inet tbt-a tbt-b tbt-tun; do ip netns add $n; ip -n $n link set lo up; done
ip link add up0 type veth peer name eth0 netns tbt-inet
ip addr add 198.51.100.1/24 dev up0; ip -6 addr add 2001:db8:ffff::1/64 dev up0 nodad; ip link set up0 up
ip -n tbt-inet addr add 198.51.100.2/24 dev eth0; ip -n tbt-inet -6 addr add 2001:db8:ffff::2/64 dev eth0 nodad
ip -n tbt-inet addr add 10.9.9.9/32 dev lo; ip -n tbt-inet link set eth0 up
ip -n tbt-inet route add 203.0.113.0/24 via 198.51.100.1; ip -n tbt-inet -6 route add 2001:db8:100::/40 via 2001:db8:ffff::1
ip route add default via 198.51.100.2; ip route add 10.9.9.0/24 via 198.51.100.2
ip link add tun0 type veth peer name eth0 netns tbt-tun; ip addr add 192.0.2.1/30 dev tun0; ip link set tun0 up
ip -n tbt-tun addr add 192.0.2.2/30 dev eth0; ip -n tbt-tun link set eth0 up; ip -n tbt-tun addr add 9.9.9.9/32 dev lo
ip -n tbt-tun route add default via 192.0.2.1
ip netns exec tbt-inet nft -f - <<X
table ip c { chain i { type filter hook input priority 0; ip saddr 203.0.113.66 counter; }; }
X`)
	plug := func(tap, ns string) { // "start the VM"
		sh(t, "ip link add "+tap+" type veth peer name eth1 netns "+ns)
	}
	plug(a, "tbt-a")
	sh(t, `ip -n tbt-a addr add 203.0.113.5/24 dev eth1; ip -n tbt-a -6 addr add 2001:db8:100:5::1/64 dev eth1 nodad; ip -n tbt-a link set eth1 up
ip -n tbt-a route add default via 203.0.113.1; ip -n tbt-a -6 route add default via fe80::1 dev eth1`)

	ctx := context.Background()
	m := New(Config{Enabled: true}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err := m.Supported(ctx); err != nil {
		t.Fatal(err)
	}
	sync := func(m *Manager) {
		t.Helper()
		if err := m.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	ping := func(ns, opts, dst string) bool {
		return ok("ip netns exec " + ns + " ping -c1 -W2 " + opts + " " + dst + " || ip netns exec " + ns + " ping -c1 -W2 " + opts + " " + dst)
	}
	check := func(want bool, what string, got bool) {
		t.Helper()
		if got != want {
			t.Errorf("%s: got %v\n%s", what, got, sh(t, "nft list table inet tossbox_public; ip route; ip -6 route; ip neigh show proxy"))
		}
	}
	icmp := &agentv1.FirewallRule{Accept: true, Protocol: "icmp"}
	devA := &agentv1.PublicNetwork{Firewall: &agentv1.Firewall{Rules: []*agentv1.FirewallRule{icmp}}, Addresses: []*agentv1.PublicAddress{
		{Address: "203.0.113.5", Prefix: "203.0.113.5/32", SubnetBits: 24, Gateway: "203.0.113.1"},
		{Address: "2001:db8:100:5::1", Prefix: "2001:db8:100:5::/64"}}}
	devB := &agentv1.PublicNetwork{Firewall: &agentv1.Firewall{Rules: []*agentv1.FirewallRule{icmp}}, Addresses: []*agentv1.PublicAddress{
		{Address: "198.51.100.50", Prefix: "198.51.100.50/32", SubnetBits: 24, Gateway: "198.51.100.2", Onlink: true},
		{Address: "2001:db8:ffff::50", Prefix: "2001:db8:ffff::50/128", Onlink: true}}}
	m.Set("a", devA)
	m.Set("b", devB) // not running yet
	sync(m)
	check(true, "routed IPv4 in", ping("tbt-inet", "", "203.0.113.5"))
	check(true, "routed IPv6 in", ping("tbt-inet", "", "2001:db8:100:5::1"))
	check(true, "IPv4 out", ping("tbt-a", "", "198.51.100.2"))
	check(true, "IPv6 out", ping("tbt-a", "", "2001:db8:ffff::2"))
	check(true, "ping the gateway", ping("tbt-a", "", "203.0.113.1"))
	if out := sh(t, "ip neigh show proxy"); strings.Contains(out, "198.51.100.50") {
		t.Errorf("proxy entry for a stopped device: %s", out)
	}

	// The rest of the routed /64 reaches the guest, too.
	sh(t, "ip -n tbt-a -6 addr add 2001:db8:100:5:1:2:3:4/128 dev lo nodad")
	check(true, "address in the routed /64", ping("tbt-inet", "", "2001:db8:100:5:1:2:3:4"))

	// Private networks are out of reach, but may connect to the device.
	check(false, "private network from the device", ping("tbt-a", "", "10.9.9.9"))
	check(true, "device from a private network", ping("tbt-inet", "-I 10.9.9.9", "203.0.113.5"))

	// Spoofed sources never leave the TAP.
	sh(t, "ip -n tbt-a addr add 203.0.113.66/32 dev eth1")
	ping("tbt-a", "-I 203.0.113.66", "198.51.100.2")
	if out := sh(t, "ip netns exec tbt-inet nft list table ip c"); !strings.Contains(out, "packets 0") {
		t.Errorf("spoofed packets got out: %s", out)
	}

	// On-link device starts: noticed, ARP and NDP answered on the uplink.
	plug(b, "tbt-b")
	if !m.linksChanged() {
		t.Error("new TAP not noticed")
	}
	sh(t, `ip -n tbt-b addr add 198.51.100.50/24 dev eth1; ip -n tbt-b -6 addr add 2001:db8:ffff::50/128 dev eth1 nodad; ip -n tbt-b link set eth1 up
ip -n tbt-b route add default via 198.51.100.2; ip -n tbt-b -6 route add default via fe80::1 dev eth1`)
	sync(m)
	check(true, "on-link IPv4 in", ping("tbt-inet", "", "198.51.100.50"))
	check(true, "on-link IPv4 out through the real gateway", ping("tbt-b", "", "198.51.100.2"))
	check(true, "on-link IPv6 in", ping("tbt-inet", "", "2001:db8:ffff::50"))
	check(true, "device to device", ping("tbt-a", "", "198.51.100.50"))
	m.Set("b", &agentv1.PublicNetwork{Addresses: devB.Addresses})
	sync(m)
	check(false, "device to device against its firewall", ping("tbt-a", "", "198.51.100.50"))

	// Someone flushes the firewall: it comes back.
	sh(t, "nft flush ruleset")
	sync(m)
	check(false, "private network after a flush", ping("tbt-a", "", "10.9.9.9"))

	// Another routing table: traffic from the address leaves through the tunnel.
	check(false, "tunnel target without the table", ping("tbt-a", "", "9.9.9.9"))
	m2 := New(Config{Enabled: true, Uplink: "up0", RouteTable: 100}, nil)
	sh(t, "ip route add default via 192.0.2.2 dev tun0 table 100; for i in all default tun0; do echo 0 > /proc/sys/net/ipv4/conf/$i/rp_filter; done")
	m2.Set("a", devA)
	m2.Set("b", devB)
	sync(m2)
	check(true, "tunnel target with the table", ping("tbt-a", "", "9.9.9.9"))
	check(true, "main table's specific routes still win", ping("tbt-a", "", "198.51.100.2"))

	// Back without the table, then everything released.
	sync(m)
	if out := sh(t, "ip rule; ip -6 rule"); strings.Contains(out, "5200") || strings.Contains(out, "5201") {
		t.Errorf("rules left: %s", out)
	}
	m.Set("a", nil)
	m.Set("b", nil)
	sync(m)
	time.Sleep(100 * time.Millisecond)
	check(false, "released address", ping("tbt-inet", "", "203.0.113.5"))
	if out := sh(t, "ip route show proto 217; ip -6 route show proto 217; ip neigh show proxy; ip -4 -br addr show "+a+" | grep 203 || true"); strings.TrimSpace(out) != "" {
		t.Errorf("left behind: %s", out)
	}
}
