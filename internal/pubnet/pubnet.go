// Package pubnet gives devices public addresses on a Linux node: real, routed
// IPv4/IPv6 addresses without NAT.
//
// Every device with public addresses has a second NIC whose host side is a TAP
// interface of its own (TapName; created by the driver's hypervisor when the
// device starts). This package owns everything around that TAP:
//
//   - host routes for the device's addresses to the TAP (route protocol
//     RouteProto, so a BGP daemon on the node can pick them up),
//   - the gateway the guest talks to: the pool's IPv4 gateway address plus
//     proxy ARP for the rest of the subnet, and fe80::1 for IPv6,
//   - ARP/NDP proxying on the uplink for on-link pools,
//   - optional policy routing (traffic from the addresses leaves through
//     another routing table, e.g. a tunnel to the router that announces them),
//   - the firewall: anti-spoofing, private networks and the node itself are off
//     limits, and the device's own inbound rules.
//
// The Manager holds the desired state of all devices and converges the node to
// it (Sync): everything is derived from the desired state and from what the
// kernel reports, so agent restarts, vanished TAPs and flushed rulesets heal.
package pubnet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
)

const (
	// TapPrefix starts the names of all public TAPs ("tbp" + 11 hex digits:
	// 14 characters, interface names have at most 15).
	TapPrefix = "tbp"
	// RouteProto is the routing protocol number of all routes, rules and
	// proxy entries of this package (BIRD: krt_source = 217).
	RouteProto = "217"
	nftTable   = "tossbox_public"
	// Policy routing rules: first the main table without its default route,
	// then the configured table.
	prefMain, prefTable = 5200, 5201
	// Gateway6 is the IPv6 gateway of every guest.
	Gateway6 = "fe80::1"
)

// Config is the node config section "public_addresses".
type Config struct {
	// Enabled turns the feature on (needs root on the host network).
	Enabled bool `yaml:"enabled"`
	// Uplink is the interface on which addresses of on-link pools are
	// answered (default: the interface of the default route).
	Uplink string `yaml:"uplink"`
	// RouteTable: traffic from public addresses uses this routing table
	// (0 = the main table). For nodes that get their prefixes through a
	// tunnel: put a default route through the tunnel into the table.
	RouteTable int `yaml:"route_table"`
	// DenyNets are destinations devices must not reach from their public
	// addresses, besides private networks (e.g. the LAN's global IPv6 prefix).
	DenyNets []string `yaml:"deny_nets"`
}

// Validate checks the config.
func (c Config) Validate() error {
	if c.RouteTable < 0 || c.RouteTable > 1<<31-1 || (c.RouteTable >= 253 && c.RouteTable <= 255) {
		return fmt.Errorf("public_addresses.route_table %d must be a table of its own (not 253-255)", c.RouteTable)
	}
	if c.Uplink != "" && !validIface(c.Uplink) {
		return fmt.Errorf("public_addresses.uplink %q is not an interface name", c.Uplink)
	}
	for _, n := range c.DenyNets {
		if _, err := netip.ParsePrefix(n); err != nil {
			return fmt.Errorf("public_addresses.deny_nets: %q is not a CIDR", n)
		}
	}
	return nil
}

func validIface(s string) bool {
	return len(s) <= 15 && s != "." && s != ".." && !strings.ContainsAny(s, "/ \t\n\"'\\*{};")
}

// Forwarding to private networks is blocked: devices get the internet, not
// the node's LAN. Replies to connections from there are fine.
var (
	private4 = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3"}
	private6 = []string{"::/127", "::ffff:0.0.0.0/96", "fc00::/7", "fe80::/10", "ff00::/8"}
)

// Addr is one public address of a device.
type Addr struct {
	Addr    netip.Addr   // configured in the guest
	Prefix  netip.Prefix // routed to the device, contains Addr
	Subnet  int          // IPv4: prefix length in the guest
	Gateway netip.Addr   // IPv4: gateway of the guest
	OnLink  bool
}

// Rule is one inbound firewall rule.
type Rule struct {
	Accept   bool
	Protocol string
	From, To int
	Sources  []netip.Prefix
}

// Device is the desired public network of one device.
type Device struct {
	Addrs         []Addr
	Rules         []Rule
	DefaultAccept bool
}

// TapName is the host side of a device's public NIC.
func TapName(deviceID string) string {
	h := sha256.Sum256([]byte("tossbox-public:" + deviceID))
	return TapPrefix + hex.EncodeToString(h[:])[:11]
}

// MAC derives a stable MAC address for a NIC of a device (the same on every
// node: the guest's network config refers to it). 52:54:00 is QEMU's prefix.
func MAC(deviceID, nic string) string {
	h := sha256.Sum256([]byte("tossbox-mac:" + nic + ":" + deviceID))
	return fmt.Sprintf("52:54:00:%02x:%02x:%02x", h[0], h[1], h[2])
}

// Parse validates a public network from the dashboard. Bad addresses are an
// error; with a bad firewall rule the returned device drops all inbound
// traffic (fail closed) and the error is returned too.
func Parse(pn *agentv1.PublicNetwork) (*Device, error) {
	d := &Device{}
	for _, a := range pn.GetAddresses() {
		addr, err := netip.ParseAddr(a.GetAddress())
		if err != nil || addr.Zone() != "" || addr.Is4In6() {
			return nil, fmt.Errorf("invalid public address %q", a.GetAddress())
		}
		p, err := netip.ParsePrefix(a.GetPrefix())
		if err != nil || p != p.Masked() || !p.Contains(addr) {
			return nil, fmt.Errorf("invalid prefix %q of public address %s", a.GetPrefix(), addr)
		}
		if !addr.IsGlobalUnicast() {
			return nil, fmt.Errorf("%s is not a unicast address", addr)
		}
		o := Addr{Addr: addr, Prefix: p, OnLink: a.GetOnlink()}
		if addr.Is4() {
			o.Subnet = int(a.GetSubnetBits())
			if o.Gateway, err = netip.ParseAddr(a.GetGateway()); err != nil || !o.Gateway.Is4() || o.Gateway == addr {
				return nil, fmt.Errorf("invalid gateway %q of public address %s", a.GetGateway(), addr)
			}
			if p.Bits() != 32 || o.Subnet < 1 || o.Subnet > 31 || !netip.PrefixFrom(addr, o.Subnet).Masked().Contains(o.Gateway) {
				return nil, fmt.Errorf("invalid subnet of public address %s", addr)
			}
		} else if p.Bits() < 48 {
			return nil, fmt.Errorf("prefix %s is too large for one device", p)
		}
		if o.OnLink && !p.IsSingleIP() {
			return nil, fmt.Errorf("prefix %s cannot be on-link: only single addresses can", p)
		}
		d.Addrs = append(d.Addrs, o)
	}
	rules, err := parseRules(pn.GetFirewall().GetRules())
	if err != nil {
		return d, err // default drop, no rules
	}
	d.Rules, d.DefaultAccept = rules, pn.GetFirewall().GetDefaultAccept()
	return d, nil
}

func parseRules(in []*agentv1.FirewallRule) ([]Rule, error) {
	var out []Rule
	for i, r := range in {
		bad := func(why string) error { return fmt.Errorf("firewall rule %d: %s", i+1, why) }
		o := Rule{Accept: r.GetAccept(), Protocol: r.GetProtocol(), From: int(r.GetPortFrom()), To: int(r.GetPortTo())}
		switch o.Protocol {
		case "tcp", "udp":
		case "icmp", "any":
			if o.From != 0 || o.To != 0 {
				return nil, bad("ports need tcp or udp")
			}
		default:
			return nil, bad(fmt.Sprintf("unknown protocol %q", o.Protocol))
		}
		if o.To == 0 {
			o.To = o.From
		}
		if o.From < 0 || o.To > 65535 || o.To < o.From || (o.From == 0 && o.To != 0) {
			return nil, bad("invalid port range")
		}
		for _, s := range r.GetSources() {
			p, err := parsePrefix(s)
			if err != nil {
				return nil, bad(fmt.Sprintf("invalid source %q", s))
			}
			o.Sources = append(o.Sources, p)
		}
		out = append(out, o)
	}
	return out, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() {
			return p, errors.New("IPv4-mapped IPv6 prefix")
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, errors.New("not an IP or CIDR")
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// compact drops prefixes that are contained in others (nft refuses
// overlapping elements in one set) and splits the rest by family.
func compact(in []netip.Prefix) (v4, v6 []string) {
	l := slices.Clone(in)
	sort.Slice(l, func(i, j int) bool {
		if l[i].Bits() != l[j].Bits() {
			return l[i].Bits() < l[j].Bits()
		}
		return l[i].Addr().Less(l[j].Addr())
	})
	var keep []netip.Prefix
	for _, p := range l {
		if !slices.ContainsFunc(keep, func(k netip.Prefix) bool { return k.Overlaps(p) }) {
			keep = append(keep, p)
			if p.Addr().Is4() {
				v4 = append(v4, p.String())
			} else {
				v6 = append(v6, p.String())
			}
		}
	}
	return v4, v6
}

// ruleset renders the nftables table, replacing an existing one in the same
// transaction. The chains run before the node's own filter chains (priority
// 0); an accept here doesn't override a drop there.
func ruleset(devs map[string]*Device, deny []string) string {
	taps := make([]string, 0, len(devs))
	for t := range devs {
		taps = append(taps, t)
	}
	sort.Strings(taps)
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	set := func(l []string) string { return "{ " + strings.Join(l, ", ") + " }" }
	verdict := func(accept bool) string {
		if accept {
			return "accept"
		}
		return "drop"
	}

	p("table inet %s\ndelete table inet %s\ntable inet %s {", nftTable, nftTable, nftTable)
	// The node itself: only neighbour discovery and ping of the gateway.
	p("  chain node {\n    ct state established,related accept")
	p("    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, echo-request } accept")
	p("    icmp type echo-request accept\n    drop\n  }")
	p("  chain input {\n    type filter hook input priority -10; policy accept;")
	p("    iifname \"%s*\" goto node\n  }", TapPrefix)

	// Traffic from devices, after the source address was checked.
	den := slices.Clone(private4)
	den6 := slices.Clone(private6)
	var extra []netip.Prefix
	for _, s := range append(append([]string{}, den...), append(den6, deny...)...) {
		if x, err := netip.ParsePrefix(s); err == nil {
			extra = append(extra, x.Masked())
		}
	}
	d4, d6 := compact(extra)
	p("  chain egress {\n    tcp flags syn tcp option maxseg size set rt mtu")
	p("    ct state established,related return")
	p("    ip daddr %s drop\n    ip6 daddr %s drop\n    return\n  }", set(d4), set(d6))
	p("  chain from_device {")
	for _, t := range taps {
		var ps []netip.Prefix
		for _, a := range devs[t].Addrs {
			ps = append(ps, a.Prefix)
		}
		v4, v6 := compact(ps)
		if len(v4) > 0 {
			p("    iifname \"%s\" ip saddr %s goto egress", t, set(v4))
		}
		if len(v6) > 0 {
			p("    iifname \"%s\" ip6 saddr %s goto egress", t, set(v6))
		}
	}
	p("    drop\n  }")

	for _, t := range taps {
		d := devs[t]
		p("  chain in_%s {", t)
		for _, r := range d.Rules {
			match := ""
			switch {
			case r.Protocol == "icmp":
				match = "meta l4proto { icmp, ipv6-icmp } "
			case r.Protocol == "any":
			case r.From == 0:
				match = "meta l4proto " + r.Protocol + " "
			case r.From == r.To:
				match = fmt.Sprintf("%s dport %d ", r.Protocol, r.From)
			default:
				match = fmt.Sprintf("%s dport %d-%d ", r.Protocol, r.From, r.To)
			}
			if len(r.Sources) == 0 {
				p("    %s%s", match, verdict(r.Accept))
				continue
			}
			v4, v6 := compact(r.Sources)
			if len(v4) > 0 {
				p("    ip saddr %s %s%s", set(v4), match, verdict(r.Accept))
			}
			if len(v6) > 0 {
				p("    ip6 saddr %s %s%s", set(v6), match, verdict(r.Accept))
			}
		}
		p("    %s\n  }", verdict(d.DefaultAccept))
	}
	p("  chain to_device {\n    ct state established,related accept\n    ct state invalid drop")
	for _, t := range taps {
		p("    oifname \"%s\" goto in_%s", t, t)
	}
	p("    drop\n  }")
	p("  chain forward {\n    type filter hook forward priority -10; policy accept;")
	p("    iifname \"%s*\" jump from_device\n    oifname \"%s*\" goto to_device\n  }\n}", TapPrefix, TapPrefix)
	return b.String()
}

// RunFunc runs a command with optional stdin and returns its stdout.
type RunFunc func(ctx context.Context, stdin, name string, args ...string) (string, error)

func execRun(ctx context.Context, stdin, name string, args ...string) (string, error) {
	bin, err := lookPath(name)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// lookPath also searches the sbin directories (not in every PATH).
func lookPath(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	for _, d := range []string{"/usr/sbin", "/sbin", "/usr/local/sbin"} {
		if p, err := exec.LookPath(filepath.Join(d, name)); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s not found", name)
}

// Manager converges the node's network to the desired state of all devices.
type Manager struct {
	cfg Config
	log *slog.Logger
	run RunFunc
	// proc and sys are /proc/sys/net and /sys/class/net (tests override them).
	proc, sys string

	mu   sync.Mutex
	devs map[string]*Device // device id -> desired state (entries are immutable)
	errs map[string]error   // device id -> last problem
	// held are addresses that may be active on the node: the desired ones
	// plus removed ones until a Sync has removed them.
	held    map[string][]string
	links   map[string]int // TAP -> ifindex at the last sync
	syncErr error

	// syncMu serializes Sync (which runs commands without holding mu).
	syncMu sync.Mutex
	// tableHash is the ruleset as nft listed it after it was loaded, and
	// want the text it was loaded from.
	tableHash, want string
}

// New creates a manager; nothing is changed on the node before the first Sync.
func New(cfg Config, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{cfg: cfg, log: log, run: execRun, proc: "/proc/sys/net", sys: "/sys/class/net",
		devs: map[string]*Device{}, errs: map[string]error{}, held: map[string][]string{}, links: map[string]int{}}
}

// Supported reports why this node can't give devices public addresses
// (nil = it can). ErrDisabled: not configured.
func (m *Manager) Supported(ctx context.Context) error {
	if m == nil || !m.cfg.Enabled {
		return ErrDisabled
	}
	if runtime.GOOS != "linux" {
		return errors.New("public addresses need a Linux node")
	}
	if _, err := m.run(ctx, "", "nft", "list", "tables"); err != nil {
		return fmt.Errorf("public addresses need root and nftables: %w", err)
	}
	if _, err := m.run(ctx, "", "ip", "-j", "link", "show", "dev", "lo"); err != nil {
		return fmt.Errorf("public addresses need iproute2: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(m.proc, "ipv4/ip_forward"), os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("public addresses need write access to /proc/sys (in a container: privileged and host network): %w", err)
	}
	f.Close()
	return nil
}

// ErrDisabled is returned by Supported on nodes without public addresses.
var ErrDisabled = errors.New("public addresses are not enabled on this node (public_addresses.enabled)")

// Set replaces a device's desired state (nil = none). Call Sync to apply it.
// Agents call it for all known devices before the first Sync.
func (m *Manager) Set(deviceID string, pn *agentv1.PublicNetwork) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.errs, deviceID)
	if len(pn.GetAddresses()) == 0 {
		delete(m.devs, deviceID)
		return
	}
	if !m.cfg.Enabled {
		m.errs[deviceID] = ErrDisabled
		return
	}
	d, err := Parse(pn)
	if err != nil {
		m.errs[deviceID] = err
	}
	if d == nil {
		delete(m.devs, deviceID)
		return
	}
	// An address belongs to one device. The dashboard guarantees that; if it
	// ever fails to, don't steal a working device's address.
	for id, o := range m.devs {
		if id == deviceID {
			continue
		}
		for _, a := range d.Addrs {
			for _, b := range o.Addrs {
				if a.Prefix.Overlaps(b.Prefix) {
					m.errs[deviceID] = fmt.Errorf("%s is still in use by device %s on this node", a.Prefix, id)
					delete(m.devs, deviceID)
					return
				}
			}
		}
	}
	m.devs[deviceID] = d
	for _, a := range d.Addrs {
		if s := a.Addr.String(); !slices.Contains(m.held[deviceID], s) {
			m.held[deviceID] = append(m.held[deviceID], s)
		}
	}
}

// Held returns the addresses the node holds for a device (removed ones too
// until they are really gone) and what is wrong with them.
func (m *Manager) Held(deviceID string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := slices.Clone(m.held[deviceID])
	err := m.errs[deviceID]
	if err == nil && len(out) > 0 {
		err = m.syncErr
	}
	return out, err
}

// Run keeps the node converged until ctx ends: new and vanished TAPs are
// noticed within seconds, changes by others (flushed firewall) within 30 s.
func (m *Manager) Run(ctx context.Context) {
	if !m.cfg.Enabled {
		return
	}
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for i := 0; ; i++ {
		if i%10 == 0 || m.linksChanged() {
			if err := m.Sync(ctx); err != nil && ctx.Err() == nil {
				m.log.Warn("public addresses", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// currentLinks lists the existing public TAPs with their ifindex.
func (m *Manager) currentLinks() map[string]int {
	out := map[string]int{}
	entries, _ := os.ReadDir(m.sys)
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), TapPrefix) || len(e.Name()) != len(TapPrefix)+11 {
			continue
		}
		b, err := os.ReadFile(filepath.Join(m.sys, e.Name(), "ifindex"))
		if err == nil {
			out[e.Name()], _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
	}
	return out
}

func (m *Manager) linksChanged() bool {
	cur := m.currentLinks()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(cur) != len(m.links) {
		return true
	}
	for k, v := range cur {
		if m.links[k] != v {
			return true
		}
	}
	return false
}

// Sync converges the node: firewall first (it needs no TAPs, so a starting
// device is never unfiltered), then links, policy rules and uplink proxies.
func (m *Manager) Sync(ctx context.Context) error {
	if m == nil || !m.cfg.Enabled {
		return nil
	}
	m.syncMu.Lock()
	defer m.syncMu.Unlock()
	m.mu.Lock()
	devs := maps.Clone(m.devs)
	m.mu.Unlock()
	links := m.currentLinks()
	if len(devs) == 0 && len(links) == 0 && m.want == "" && !m.leftovers(ctx) {
		return nil // never used: leave the node alone
	}
	err := m.sync(ctx, devs, links)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.syncErr = err
	if err != nil {
		m.links = map[string]int{} // retry on the next tick
		return err
	}
	m.links = links
	for id := range m.held {
		// Set may have run meanwhile: keep what is desired now, too.
		var l []string
		for _, d := range []*Device{devs[id], m.devs[id]} {
			if d == nil {
				continue
			}
			for _, a := range d.Addrs {
				if s := a.Addr.String(); !slices.Contains(l, s) {
					l = append(l, s)
				}
			}
		}
		if len(l) == 0 {
			delete(m.held, id)
		} else {
			m.held[id] = l
		}
	}
	return nil
}

// leftovers reports whether an earlier run left its firewall table behind.
func (m *Manager) leftovers(ctx context.Context) bool {
	_, err := m.run(ctx, "", "nft", "list", "table", "inet", nftTable)
	return err == nil
}

func (m *Manager) sync(ctx context.Context, devs map[string]*Device, links map[string]int) error {
	byTap := map[string]*Device{}
	for id, d := range devs {
		byTap[TapName(id)] = d
	}
	if err := m.syncFirewall(ctx, byTap); err != nil {
		return fmt.Errorf("firewall: %w", err)
	}
	if len(devs) > 0 {
		if err := m.ensureForwarding(); err != nil {
			return err
		}
	}
	var errs []error
	active := map[string]*Device{} // devices whose TAP exists: running
	for tap := range links {
		d := byTap[tap]
		if d == nil {
			d = &Device{} // no addresses (any more): remove the routes
		}
		if err := m.syncLink(ctx, tap, d); err != nil {
			errs = append(errs, err)
			continue
		}
		active[tap] = d
	}
	if err := m.syncRules(ctx, active); err != nil {
		errs = append(errs, err)
	}
	if err := m.syncProxies(ctx, active); err != nil {
		errs = append(errs, err)
	}
	if len(devs) > 0 {
		m.dockerChains(ctx)
	}
	return errors.Join(errs...)
}

func (m *Manager) listTable(ctx context.Context) (string, error) {
	out, err := m.run(ctx, "", "nft", "list", "table", "inet", nftTable)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte(out))
	return hex.EncodeToString(h[:]), nil
}

func (m *Manager) syncFirewall(ctx context.Context, byTap map[string]*Device) error {
	want := ruleset(byTap, m.cfg.DenyNets)
	if want == m.want && m.tableHash != "" {
		if h, err := m.listTable(ctx); err == nil && h == m.tableHash {
			return nil
		}
		m.log.Warn("the public address firewall was changed or removed, loading it again")
	}
	if _, err := m.run(ctx, want, "nft", "-f", "-"); err != nil {
		return err
	}
	h, err := m.listTable(ctx)
	if err != nil {
		return err
	}
	m.want, m.tableHash = want, h
	return nil
}

func (m *Manager) readSysctl(path string) string {
	b, _ := os.ReadFile(filepath.Join(m.proc, path))
	return strings.TrimSpace(string(b))
}

func (m *Manager) writeSysctl(path, val string) error {
	if m.readSysctl(path) == val {
		return nil
	}
	return os.WriteFile(filepath.Join(m.proc, path), []byte(val+"\n"), 0o644)
}

// ensureForwarding turns on IP forwarding. With IPv6 forwarding the kernel
// ignores router advertisements unless accept_ra is 2: interfaces that use
// them are switched, or the node would lose its own IPv6 default route.
func (m *Manager) ensureForwarding() error {
	if err := m.writeSysctl("ipv4/ip_forward", "1"); err != nil {
		return fmt.Errorf("enable IPv4 forwarding: %w", err)
	}
	if m.readSysctl("ipv6/conf/all/forwarding") == "1" {
		return nil
	}
	if _, err := os.Stat(filepath.Join(m.proc, "ipv6/conf/all")); err != nil {
		return nil // no IPv6 on this node
	}
	confs, _ := os.ReadDir(filepath.Join(m.proc, "ipv6/conf"))
	for _, c := range confs {
		p := "ipv6/conf/" + c.Name() + "/accept_ra"
		if c.Name() != "all" && m.readSysctl(p) == "1" {
			if err := m.writeSysctl(p, "2"); err != nil {
				return fmt.Errorf("keep accepting router advertisements on %s: %w", c.Name(), err)
			}
		}
	}
	if err := m.writeSysctl("ipv6/conf/all/forwarding", "1"); err != nil {
		return fmt.Errorf("enable IPv6 forwarding: %w", err)
	}
	return nil
}

type ipRoute struct {
	Dst     string `json:"dst"`
	Gateway string `json:"gateway"`
}

// ipJSON runs "ip -j ..." and decodes the output (empty output = nothing).
func (m *Manager) ipJSON(ctx context.Context, v any, args ...string) error {
	out, err := m.run(ctx, "", "ip", append([]string{"-j", "-N"}, args...)...)
	if err != nil {
		return err
	}
	if strings.TrimSpace(out) == "" {
		return nil
	}
	if err := json.Unmarshal([]byte(out), v); err != nil {
		return fmt.Errorf("ip %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

func (m *Manager) ip(ctx context.Context, args ...string) error {
	_, err := m.run(ctx, "", "ip", args...)
	return err
}

func family(a netip.Addr) string {
	if a.Is4() {
		return "-4"
	}
	return "-6"
}

// syncLink sets up one TAP: gateway addresses, ARP proxying and the routes.
func (m *Manager) syncLink(ctx context.Context, tap string, d *Device) error {
	gws := map[string]bool{}
	v6 := false
	type route struct{ dst, via string }
	want := map[string][]route{"-4": nil, "-6": nil}
	for _, a := range d.Addrs {
		f := family(a.Addr)
		if a.Addr.Is4() {
			if !a.OnLink { // on-link: the gateway is the real router, reached through proxy ARP
				gws[a.Gateway.String()] = true
			}
		} else {
			v6 = true
		}
		host := netip.PrefixFrom(a.Addr, a.Addr.BitLen())
		want[f] = append(want[f], route{dst: host.String()})
		if a.Prefix != host { // the rest of the prefix is routed via the guest
			want[f] = append(want[f], route{dst: a.Prefix.String(), via: a.Addr.String()})
		}
	}
	// No router advertisements from guests; answer ARP for the subnet at once.
	_ = m.writeSysctl("ipv6/conf/"+tap+"/accept_ra", "0")
	_ = m.writeSysctl("ipv4/neigh/"+tap+"/proxy_delay", "0")
	if len(want["-4"]) > 0 {
		if err := m.writeSysctl("ipv4/conf/"+tap+"/proxy_arp", "1"); err != nil {
			return fmt.Errorf("proxy ARP on %s: %w", tap, err)
		}
	}
	if err := m.ip(ctx, "link", "set", "dev", tap, "up"); err != nil {
		return err
	}
	if v6 {
		if err := m.writeSysctl("ipv6/conf/"+tap+"/disable_ipv6", "0"); err != nil {
			return fmt.Errorf("enable IPv6 on %s: %w", tap, err)
		}
		if err := m.ip(ctx, "-6", "addr", "replace", Gateway6+"/64", "dev", tap, "nodad"); err != nil {
			return err
		}
	}
	var links []struct {
		AddrInfo []struct {
			Family string `json:"family"`
			Local  string `json:"local"`
			Bits   int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if err := m.ipJSON(ctx, &links, "-4", "addr", "show", "dev", tap); err != nil {
		return err
	}
	for _, l := range links {
		for _, a := range l.AddrInfo {
			if a.Family != "inet" {
				continue
			}
			if a.Bits == 32 && gws[a.Local] {
				delete(gws, a.Local)
			} else if err := m.ip(ctx, "-4", "addr", "del", fmt.Sprintf("%s/%d", a.Local, a.Bits), "dev", tap); err != nil {
				return err
			}
		}
	}
	for g := range gws {
		if err := m.ip(ctx, "-4", "addr", "add", g+"/32", "dev", tap); err != nil {
			return err
		}
	}
	for _, f := range []string{"-4", "-6"} {
		var have []ipRoute
		if err := m.ipJSON(ctx, &have, f, "route", "show", "dev", tap, "proto", RouteProto); err != nil {
			return err
		}
		got := map[route]bool{}
		for _, r := range have {
			p, err := parsePrefix(r.Dst)
			if err != nil {
				continue
			}
			o := route{dst: p.String(), via: r.Gateway}
			if slices.Contains(want[f], o) {
				got[o] = true
			} else if err := m.ip(ctx, f, "route", "del", p.String(), "dev", tap, "proto", RouteProto); err != nil {
				return err
			}
		}
		for _, r := range want[f] {
			if got[r] {
				continue
			}
			args := []string{f, "route", "replace", r.dst}
			if r.via != "" {
				args = append(args, "via", r.via, "onlink") // onlink: BIRD ignores other next hops outside of connected subnets
			}
			if err := m.ip(ctx, append(args, "dev", tap, "proto", RouteProto)...); err != nil {
				return err
			}
		}
	}
	return nil
}

// syncRules sends traffic from the addresses of running devices to the
// configured routing table (after the specific routes of the main table).
func (m *Manager) syncRules(ctx context.Context, active map[string]*Device) error {
	type rule struct {
		pref int
		src  netip.Prefix
	}
	for _, f := range []string{"-4", "-6"} {
		want := map[rule]bool{}
		if m.cfg.RouteTable > 0 {
			for _, d := range active {
				for _, a := range d.Addrs {
					if family(a.Addr) == f {
						want[rule{prefMain, a.Prefix}], want[rule{prefTable, a.Prefix}] = true, true
					}
				}
			}
		}
		var have []struct {
			Priority int    `json:"priority"`
			Src      string `json:"src"`
			Len      int    `json:"srclen"`
			Table    string `json:"table"`
			Protocol string `json:"protocol"`
		}
		if err := m.ipJSON(ctx, &have, f, "rule", "show"); err != nil {
			if f == "-6" && len(want) == 0 {
				continue // no IPv6 on this node
			}
			return err
		}
		for _, h := range have {
			if h.Protocol != RouteProto {
				continue
			}
			var r rule
			if a, err := netip.ParseAddr(h.Src); err == nil {
				bits := h.Len
				if bits == 0 {
					bits = a.BitLen()
				}
				r = rule{h.Priority, netip.PrefixFrom(a, bits)}
			}
			table := h.Table == "main" || h.Table == "254"
			if h.Priority == prefTable {
				table = h.Table == strconv.Itoa(m.cfg.RouteTable)
			}
			if want[r] && table {
				delete(want, r)
				continue
			}
			args := []string{f, "rule", "del", "pref", strconv.Itoa(h.Priority)}
			if r.src.IsValid() {
				args = append(args, "from", r.src.String())
			}
			if err := m.ip(ctx, append(args, "protocol", RouteProto)...); err != nil {
				return err
			}
		}
		for r := range want {
			args := []string{f, "rule", "add", "from", r.src.String(), "pref", strconv.Itoa(r.pref), "protocol", RouteProto}
			if r.pref == prefMain {
				args = append(args, "lookup", "main", "suppress_prefixlength", "0")
			} else {
				args = append(args, "lookup", strconv.Itoa(m.cfg.RouteTable))
			}
			if err := m.ip(ctx, args...); err != nil {
				return err
			}
		}
	}
	return nil
}

// uplink is the configured uplink or the interface of the default route (of
// the other family if this one has none).
func (m *Manager) uplink(ctx context.Context, f string) (string, error) {
	if m.cfg.Uplink != "" {
		return m.cfg.Uplink, nil
	}
	other := map[string]string{"-4": "-6", "-6": "-4"}[f]
	for _, fam := range []string{f, other} {
		var routes []struct {
			Dev string `json:"dev"`
		}
		if err := m.ipJSON(ctx, &routes, fam, "route", "show", "default"); err == nil && len(routes) > 0 && routes[0].Dev != "" {
			return routes[0].Dev, nil
		}
	}
	return "", errors.New("no default route: set public_addresses.uplink for on-link addresses")
}

// syncProxies answers ARP/NDP on the uplink for on-link addresses of
// running devices.
func (m *Manager) syncProxies(ctx context.Context, active map[string]*Device) error {
	var errs []error
	for _, f := range []string{"-4", "-6"} {
		type entry struct{ addr, dev string }
		want := map[entry]bool{}
		for _, d := range active {
			for _, a := range d.Addrs {
				if a.OnLink && family(a.Addr) == f {
					up, err := m.uplink(ctx, f)
					if err != nil {
						errs = append(errs, err)
						continue
					}
					want[entry{a.Addr.String(), up}] = true
					if f == "-6" {
						if err := m.writeSysctl("ipv6/conf/"+up+"/proxy_ndp", "1"); err != nil {
							errs = append(errs, fmt.Errorf("proxy NDP on %s: %w", up, err))
						}
					}
				}
			}
		}
		var have []struct {
			Dst      string `json:"dst"`
			Dev      string `json:"dev"`
			Protocol string `json:"protocol"`
		}
		if err := m.ipJSON(ctx, &have, f, "neigh", "show", "proxy"); err != nil {
			return err
		}
		for _, h := range have {
			if h.Protocol != RouteProto {
				continue
			}
			e := entry{h.Dst, h.Dev}
			if want[e] {
				delete(want, e)
				continue
			}
			if err := m.ip(ctx, f, "neigh", "del", "proxy", h.Dst, "dev", h.Dev); err != nil {
				return err
			}
		}
		for e := range want {
			if err := m.ip(ctx, f, "neigh", "replace", "proxy", e.addr, "dev", e.dev, "protocol", RouteProto); err != nil {
				return err
			}
		}
	}
	return errors.Join(errs...)
}

// dockerChains lets public traffic through Docker's FORWARD policy DROP; our
// own table has filtered it already. Best effort: Docker may not be there.
func (m *Manager) dockerChains(ctx context.Context) {
	for _, ipt := range []string{"iptables", "ip6tables"} {
		if _, err := m.run(ctx, "", ipt, "-w", "-S", "DOCKER-USER"); err != nil {
			continue
		}
		for _, dir := range []string{"-i", "-o"} {
			rule := []string{dir, TapPrefix + "+", "-j", "ACCEPT"}
			if _, err := m.run(ctx, "", ipt, append([]string{"-w", "-C", "DOCKER-USER"}, rule...)...); err != nil {
				_, _ = m.run(ctx, "", ipt, append([]string{"-w", "-I", "DOCKER-USER"}, rule...)...)
			}
		}
	}
}
