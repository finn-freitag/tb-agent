package pubnet

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
)

func v4(a string) *agentv1.PublicAddress {
	return &agentv1.PublicAddress{Address: a, Prefix: a + "/32", SubnetBits: 24, Gateway: "203.0.113.1"}
}

func net4(rules ...*agentv1.FirewallRule) *agentv1.PublicNetwork {
	return &agentv1.PublicNetwork{Addresses: []*agentv1.PublicAddress{v4("203.0.113.5")}, Firewall: &agentv1.Firewall{Rules: rules}}
}

func TestParseAddresses(t *testing.T) {
	ok := []*agentv1.PublicAddress{
		v4("203.0.113.5"),
		{Address: "2001:db8::5", Prefix: "2001:db8::5/128"},
		{Address: "2001:db8:1::1", Prefix: "2001:db8:1::/64"},
		{Address: "198.51.100.9", Prefix: "198.51.100.9/32", SubnetBits: 24, Gateway: "198.51.100.1", Onlink: true},
	}
	for _, a := range ok {
		if _, err := Parse(&agentv1.PublicNetwork{Addresses: []*agentv1.PublicAddress{a}}); err != nil {
			t.Errorf("%v: %v", a, err)
		}
	}
	bad := []*agentv1.PublicAddress{
		{Address: "x", Prefix: "203.0.113.5/32"},
		{Address: "203.0.113.5", Prefix: "203.0.113.6/32", SubnetBits: 24, Gateway: "203.0.113.1"},
		{Address: "203.0.113.5", Prefix: "203.0.113.0/24", SubnetBits: 24, Gateway: "203.0.113.1"}, // whole IPv4 net
		{Address: "203.0.113.5", Prefix: "203.0.113.5/32", SubnetBits: 24, Gateway: "192.0.2.1"},   // unreachable gateway
		{Address: "203.0.113.5", Prefix: "203.0.113.5/32", SubnetBits: 24, Gateway: "203.0.113.5"}, // itself
		{Address: "127.0.0.1", Prefix: "127.0.0.1/32", SubnetBits: 8, Gateway: "127.0.0.2"},        // loopback
		{Address: "fe80::5", Prefix: "fe80::5/128"},
		{Address: "::ffff:203.0.113.5", Prefix: "::ffff:203.0.113.5/128"},
		{Address: "2001:db8::1", Prefix: "2001:db8::/32"},
		{Address: "2001:db8:1::1", Prefix: "2001:db8:1::1/64"},              // host bits
		{Address: "2001:db8:1::1", Prefix: "2001:db8:1::/64", Onlink: true}, // NDP proxy is per address
	}
	for _, a := range bad {
		if d, err := Parse(&agentv1.PublicNetwork{Addresses: []*agentv1.PublicAddress{a}}); err == nil || d != nil {
			t.Errorf("accepted %v", a)
		}
	}
}

func TestBadFirewallFailsClosed(t *testing.T) {
	for _, r := range []*agentv1.FirewallRule{
		{Accept: true, Protocol: "tcp; accept"},
		{Accept: true, Protocol: ""},
		{Accept: true, Protocol: "tcp", PortFrom: 70000},
		{Accept: true, Protocol: "tcp", PortFrom: 90, PortTo: 80},
		{Accept: true, Protocol: "tcp", PortTo: 80},
		{Accept: true, Protocol: "icmp", PortFrom: 1},
		{Accept: true, Protocol: "tcp", Sources: []string{"any } accept #"}},
	} {
		pn := net4(&agentv1.FirewallRule{Accept: true, Protocol: "any"}, r)
		pn.Firewall.DefaultAccept = true
		d, err := Parse(pn)
		if err == nil || d == nil || len(d.Addrs) != 1 || d.DefaultAccept || len(d.Rules) != 0 {
			t.Errorf("%v: %+v, %v", r, d, err)
		}
	}
}

func TestRuleset(t *testing.T) {
	d, err := Parse(net4(
		&agentv1.FirewallRule{Accept: true, Protocol: "icmp"},
		&agentv1.FirewallRule{Protocol: "tcp", PortFrom: 22, Sources: []string{"192.0.2.9"}},
		&agentv1.FirewallRule{Accept: true, Protocol: "tcp", PortFrom: 22, Sources: []string{"192.0.2.0/24", "192.0.2.128/25", "2001:db8::/32"}},
		&agentv1.FirewallRule{Accept: true, Protocol: "udp", PortFrom: 6000, PortTo: 6100},
		&agentv1.FirewallRule{Accept: true, Protocol: "udp"},
	))
	if err != nil {
		t.Fatal(err)
	}
	tap := TapName("dev-1")
	rs := ruleset(map[string]*Device{tap: d}, []string{"2001:db8:99::/48"})
	for _, w := range []string{
		`iifname "` + tap + `" ip saddr { 203.0.113.5/32 } goto egress`,
		"  chain in_" + tap + " {\n    meta l4proto { icmp, ipv6-icmp } accept\n    ip saddr { 192.0.2.9/32 } tcp dport 22 drop\n" +
			"    ip saddr { 192.0.2.0/24 } tcp dport 22 accept\n    ip6 saddr { 2001:db8::/32 } tcp dport 22 accept\n" +
			"    udp dport 6000-6100 accept\n    meta l4proto udp accept\n    drop\n  }",
		"2001:db8:99::/48",
	} {
		if !strings.Contains(rs, w) {
			t.Errorf("missing %q in\n%s", w, rs)
		}
	}
	// The kernel's parser must accept it (needs no root with -c in most
	// environments; skipped if nft can't run here).
	if bin, err := lookPath("nft"); err == nil {
		cmd := exec.Command(bin, "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(rs)
		if out, err := cmd.CombinedOutput(); err != nil && !strings.Contains(string(out), "Operation not permitted") {
			t.Fatalf("nft: %v\n%s", err, out)
		}
	}
}

func TestNames(t *testing.T) {
	a, b := TapName("device-a"), TapName("device-b")
	if a == b || len(a) != 14 || a != TapName("device-a") {
		t.Fatalf("%q %q", a, b)
	}
	if m := MAC("device-a", "public"); m == MAC("device-a", "internal") || !strings.HasPrefix(m, "52:54:00:") || len(m) != 17 {
		t.Fatal(m)
	}
}

// fakeNode answers like a node without any of our state; fail makes one
// command fail.
func fakeManager(t *testing.T, fail *string) (*Manager, *[]string) {
	t.Helper()
	m := New(Config{Enabled: true}, nil)
	m.proc, m.sys = t.TempDir(), t.TempDir()
	for f, v := range map[string]string{"ipv4/ip_forward": "0", "ipv6/conf/all/forwarding": "0", "ipv6/conf/all/accept_ra": "1",
		"ipv6/conf/eth0/accept_ra": "1", "ipv6/conf/eth1/accept_ra": "0"} {
		p := filepath.Join(m.proc, f)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(v+"\n"), 0o644)
	}
	var cmds []string
	m.run = func(_ context.Context, stdin, name string, args ...string) (string, error) {
		c := name + " " + strings.Join(args, " ")
		cmds = append(cmds, c)
		if fail != nil && *fail != "" && strings.Contains(c, *fail) {
			return "", errors.New("boom")
		}
		if name == "iptables" || name == "ip6tables" {
			return "", errors.New("no docker")
		}
		return "", nil
	}
	return m, &cmds
}

func TestReleasedAddressIsHeldUntilRemoved(t *testing.T) {
	fail := ""
	m, _ := fakeManager(t, &fail)
	ctx := context.Background()
	m.Set("a", net4())
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	held := func() []string { l, _ := m.Held("a"); return l }
	if !slices.Equal(held(), []string{"203.0.113.5"}) {
		t.Fatal(held())
	}
	fail = "nft -f"
	m.Set("a", nil)
	if err := m.Sync(ctx); err == nil || !slices.Equal(held(), []string{"203.0.113.5"}) {
		t.Fatalf("released although removing it failed: %v %v", held(), err)
	}
	fail = ""
	if err := m.Sync(ctx); err != nil || len(held()) != 0 {
		t.Fatalf("still held: %v %v", held(), err)
	}
	// The same address on a second device is refused while it is in use.
	m.Set("a", net4())
	m.Set("b", net4())
	if l, err := m.Held("b"); err == nil || len(l) != 0 {
		t.Fatalf("stole the address: %v %v", l, err)
	}
}

func TestForwardingKeepsRouterAdvertisements(t *testing.T) {
	m, _ := fakeManager(t, nil)
	m.Set("a", net4())
	if err := m.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]string{"ipv4/ip_forward": "1", "ipv6/conf/all/forwarding": "1", "ipv6/conf/eth0/accept_ra": "2", "ipv6/conf/eth1/accept_ra": "0"} {
		if got := m.readSysctl(f); got != want {
			t.Errorf("%s = %s, want %s", f, got, want)
		}
	}
}

func TestUnusedLeavesNodeAlone(t *testing.T) {
	fail := "nft list table"
	m, cmds := fakeManager(t, &fail)
	m.Set("a", nil)
	if err := m.Sync(context.Background()); err != nil || len(*cmds) != 1 || m.readSysctl("ipv4/ip_forward") != "0" {
		t.Fatalf("%v %v", err, *cmds)
	}
	var off *Manager
	if err := off.Sync(context.Background()); err != nil || !errors.Is(off.Supported(context.Background()), ErrDisabled) {
		t.Fatal(err)
	}
}
