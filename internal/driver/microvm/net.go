//go:build linux

package microvm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Networking: every device gets its own TAP interface and a routed /30
// carved from the driver's subnet (host = first usable address, guest =
// second). There is no bridge: devices cannot see each other's traffic and
// the nftables rules below drop forwarding between TAPs. Guests are
// configured statically through cloud-init network-config.

const (
	tapPrefix = "tbm"
	nftTable  = "tossbox_microvm"
	natTable  = "tossbox_microvm_nat"
	// nftOfflineSet holds the TAP names of devices with the "offline" policy.
	nftOfflineSet = "offline"
)

// privateRanges are never reachable from devices with the "internet" policy
// (the node's own networks, tailnets, link-local, multicast).
var privateRanges = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3",
}

// netAddrs returns host and guest address of a device slot in subnet.
func netAddrs(subnet netip.Prefix, slot int) (host, guest netip.Addr, err error) {
	if slot < 0 || slot >= slotCount(subnet) {
		return host, guest, fmt.Errorf("microvm: slot %d outside of %s", slot, subnet)
	}
	base := subnet.Masked().Addr().As4()
	n := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	n += uint32(slot) * 4
	at := func(off uint32) netip.Addr {
		v := n + off
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
	}
	return at(1), at(2), nil
}

// slotCount is the number of /30 networks in subnet.
func slotCount(subnet netip.Prefix) int { return 1 << (30 - subnet.Bits()) }

// freeSlot picks the lowest slot not in used.
func freeSlot(subnet netip.Prefix, used map[int]bool) (int, error) {
	for s := 0; s < slotCount(subnet); s++ {
		if !used[s] {
			return s, nil
		}
	}
	return 0, fmt.Errorf("microvm: no free network slot in %s", subnet)
}

func tapName(slot int) string { return fmt.Sprintf("%s%d", tapPrefix, slot) }

// macFor derives a stable locally administered MAC from the device id (the
// same on every node, so restored devices keep their MAC).
func macFor(id string) string {
	h := sha256.Sum256([]byte("tossbox-microvm:" + id))
	return fmt.Sprintf("06:%02x:%02x:%02x:%02x:%02x", h[0], h[1], h[2], h[3], h[4])
}

// nftGuestSet holds (TAP, guest address) pairs: the only source address a
// guest may use on its TAP.
const nftGuestSet = "guests"

// tapInfo is what the firewall knows about a device's TAP.
type tapInfo struct {
	Guest   netip.Addr
	Offline bool
}

// firewallRules renders the nftables ruleset (replacing an existing one in
// one transaction): input from devices is dropped (they don't get to talk to
// the node itself); traffic from a device is default-deny: IPv4 only, only
// from the device's own address (no spoofing, no loose rp_filter holes),
// nothing if the device is offline, nothing to private networks, and only
// then accepted; devices can't reach each other and nothing outside can be
// routed into them except replies. Masquerading lives in its own ip table.
// taps are the devices' TAPs to put into the sets right away (so that
// recreating the ruleset never opens a window for offline devices).
func firewallRules(subnet netip.Prefix, taps map[string]tapInfo) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\n", nftTable, nftTable)
	fmt.Fprintf(&b, "table ip %s\ndelete table ip %s\n", natTable, natTable)
	names := make([]string, 0, len(taps))
	for t := range taps {
		names = append(names, t)
	}
	sort.Strings(names)
	var off, guests []string
	for _, t := range names {
		if taps[t].Offline {
			off = append(off, fmt.Sprintf("%q", t))
		}
		if taps[t].Guest.IsValid() {
			guests = append(guests, fmt.Sprintf("%q . %s", t, taps[t].Guest))
		}
	}
	elements := func(l []string) string {
		if len(l) == 0 {
			return ""
		}
		return "; elements = { " + strings.Join(l, ", ") + " }"
	}
	fmt.Fprintf(&b, "table inet %s {\n", nftTable)
	fmt.Fprintf(&b, "  set %s { type ifname%s; }\n", nftOfflineSet, elements(off))
	fmt.Fprintf(&b, "  set %s { type ifname . ipv4_addr%s; }\n", nftGuestSet, elements(guests))
	// Priority -10: before the node's own filter chains (priority 0).
	b.WriteString("  chain input {\n    type filter hook input priority -10; policy accept;\n")
	fmt.Fprintf(&b, "    iifname \"%s*\" ct state established,related accept\n    iifname \"%s*\" drop\n  }\n", tapPrefix, tapPrefix)
	b.WriteString("  chain forward {\n    type filter hook forward priority -10; policy accept;\n")
	fmt.Fprintf(&b, "    iifname \"%s*\" meta nfproto != ipv4 drop\n", tapPrefix)
	fmt.Fprintf(&b, "    iifname \"%s*\" iifname . ip saddr != @%s drop\n", tapPrefix, nftGuestSet)
	fmt.Fprintf(&b, "    iifname @%s drop\n", nftOfflineSet)
	fmt.Fprintf(&b, "    iifname \"%s*\" ip daddr { %s } drop\n", tapPrefix, strings.Join(privateRanges, ", "))
	fmt.Fprintf(&b, "    oifname \"%s*\" ct state established,related accept\n    oifname \"%s*\" drop\n", tapPrefix, tapPrefix)
	fmt.Fprintf(&b, "    iifname \"%s*\" accept\n  }\n}\n", tapPrefix)
	fmt.Fprintf(&b, "table ip %s {\n  chain postrouting {\n    type nat hook postrouting priority srcnat; policy accept;\n", natTable)
	fmt.Fprintf(&b, "    ip saddr %s oifname != \"%s*\" masquerade\n  }\n}\n", subnet.Masked(), tapPrefix)
	return b.String()
}

// runFunc runs a command with optional stdin and returns its combined output.
type runFunc func(ctx context.Context, stdin string, name string, args ...string) (string, error)

func execRun(ctx context.Context, stdin string, name string, args ...string) (string, error) {
	bin, err := lookPath(name)
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return out.String(), nil
}

// hostNet configures the node's networking for devices.
type hostNet struct {
	subnet     netip.Prefix
	dockerUser bool
	run        runFunc

	mu sync.Mutex
	// taps is what the ruleset's sets must contain (the source of truth:
	// whatever else touches the sets or the rules is undone by ensureFirewall).
	taps map[string]tapInfo
	// ruleHash is the hash of the chains as nft listed them after the
	// ruleset was created ("" until then).
	ruleHash string
}

// chainsHash lists the chains of the ruleset and hashes them.
func (n *hostNet) chainsHash(ctx context.Context) (string, error) {
	h := sha256.New()
	for _, c := range []string{"input", "forward"} {
		out, err := n.run(ctx, "", "nft", "list", "chain", "inet", nftTable, c)
		if err != nil {
			return "", err
		}
		h.Write([]byte(out))
	}
	out, err := n.run(ctx, "", "nft", "list", "chain", "ip", natTable, "postrouting")
	if err != nil {
		return "", err
	}
	h.Write([]byte(out))
	return hex.EncodeToString(h.Sum(nil)), nil
}

var (
	reQuoted = regexp.MustCompile(`"([^"]+)"`)
	rePair   = regexp.MustCompile(`"([^"]+)"\s*\.\s*([0-9.]+)`)
)

// setsMatch compares the elements of the offline and guest sets with the
// registered TAPs.
func (n *hostNet) setsMatch(ctx context.Context) bool {
	off, err := n.run(ctx, "", "nft", "list", "set", "inet", nftTable, nftOfflineSet)
	if err != nil {
		return false
	}
	guests, err := n.run(ctx, "", "nft", "list", "set", "inet", nftTable, nftGuestSet)
	if err != nil {
		return false
	}
	gotOff, gotGuests := map[string]bool{}, map[string]string{}
	for _, m := range reQuoted.FindAllStringSubmatch(strings.TrimPrefix(off, "table"), -1) {
		gotOff[m[1]] = true
	}
	for _, m := range rePair.FindAllStringSubmatch(guests, -1) {
		gotGuests[m[1]] = m[2]
	}
	wantOff, wantGuests := 0, 0
	for tap, info := range n.taps {
		if info.Offline {
			wantOff++
			if !gotOff[tap] {
				return false
			}
		}
		if info.Guest.IsValid() {
			wantGuests++
			if gotGuests[tap] != info.Guest.String() {
				return false
			}
		}
	}
	return len(gotOff) == wantOff && len(gotGuests) == wantGuests
}

// baselined reports whether this run has installed the ruleset (and so can
// tell changes from its own state).
func (n *hostNet) baselined() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.ruleHash != ""
}

// ensureFirewall (re)creates the ruleset if it is missing, was changed
// (rules, or the offline/guest sets differ from the registered TAPs),
// enables IPv4 forwarding and opens Docker's FORWARD chain for device
// traffic. It reports whether the ruleset was (re)created. The ruleset is
// replaced in one transaction, with the current set elements in it.
func (n *hostNet) ensureFirewall(ctx context.Context) (created bool, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	ok := false
	if n.ruleHash != "" {
		if h, err := n.chainsHash(ctx); err == nil && h == n.ruleHash {
			ok = n.setsMatch(ctx)
		}
	}
	if !ok {
		if _, err := n.run(ctx, firewallRules(n.subnet, n.taps), "nft", "-f", "-"); err != nil {
			return false, fmt.Errorf("microvm: firewall: %w", err)
		}
		created = true
		if h, err := n.chainsHash(ctx); err == nil {
			n.ruleHash = h
		} else {
			n.ruleHash = ""
		}
	}
	if b, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); strings.TrimSpace(string(b)) != "1" {
		if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644); err != nil {
			return created, fmt.Errorf("microvm: enable IPv4 forwarding: %w", err)
		}
	}
	if n.dockerUser {
		n.dockerChain(ctx)
	}
	return created, nil
}

// dockerChain lets device traffic through Docker's FORWARD policy DROP.
// Best effort: Docker (iptables) may not be installed at all.
func (n *hostNet) dockerChain(ctx context.Context) {
	if _, err := n.run(ctx, "", "iptables", "-w", "-S", "DOCKER-USER"); err != nil {
		return
	}
	for _, r := range [][]string{
		{"-i", tapPrefix + "+", "-j", "ACCEPT"},
		{"-o", tapPrefix + "+", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
	} {
		if _, err := n.run(ctx, "", "iptables", append([]string{"-w", "-C", "DOCKER-USER"}, r...)...); err == nil {
			continue
		}
		_, _ = n.run(ctx, "", "iptables", append([]string{"-w", "-I", "DOCKER-USER"}, r...)...)
	}
}

// createTap (re)creates the device's TAP with the host side address and
// allows only the guest's address as its source. The guest has no IPv6.
func (n *hostNet) createTap(ctx context.Context, tap string, host, guest netip.Addr) error {
	_, _ = n.run(ctx, "", "ip", "link", "del", tap)
	for _, args := range [][]string{
		{"tuntap", "add", "dev", tap, "mode", "tap"},
		{"addr", "add", host.String() + "/30", "dev", tap},
		{"link", "set", tap, "up"},
	} {
		if _, err := n.run(ctx, "", "ip", args...); err != nil {
			_, _ = n.run(ctx, "", "ip", "link", "del", tap)
			return err
		}
	}
	// Best effort: no IPv6 on the host side (no link-local, no router
	// advertisements); the firewall drops IPv6 from devices anyway.
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+tap+"/disable_ipv6", []byte("1\n"), 0o644)
	// Registry and sets change together, under the lock ensureFirewall
	// verifies them with.
	n.mu.Lock()
	if n.taps == nil {
		n.taps = map[string]tapInfo{}
	}
	info := n.taps[tap]
	info.Guest = guest
	n.taps[tap] = info
	_, err := n.run(ctx, "", "nft", "add", "element", "inet", nftTable, nftGuestSet, "{", tap, ".", guest.String(), "}")
	n.mu.Unlock()
	if err != nil {
		n.deleteTap(ctx, tap)
		return fmt.Errorf("allow guest address: %w", err)
	}
	return nil
}

func (n *hostNet) deleteTap(ctx context.Context, tap string) {
	n.mu.Lock()
	info := n.taps[tap]
	delete(n.taps, tap)
	_, _ = n.run(ctx, "", "nft", "delete", "element", "inet", nftTable, nftOfflineSet, "{", tap, "}")
	if info.Guest.IsValid() {
		_, _ = n.run(ctx, "", "nft", "delete", "element", "inet", nftTable, nftGuestSet, "{", tap, ".", info.Guest.String(), "}")
	}
	n.mu.Unlock()
	_, _ = n.run(ctx, "", "ip", "link", "del", tap)
}

// track registers the TAP of a device that is already running (adopted
// after an agent restart) so that ensureFirewall keeps its set elements.
// TAPs the driver registered itself are left alone (they are newer than
// the saved state).
func (n *hostNet) track(tap string, guest netip.Addr, offline bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.taps == nil {
		n.taps = map[string]tapInfo{}
	}
	if _, ok := n.taps[tap]; !ok {
		n.taps[tap] = tapInfo{Guest: guest, Offline: offline}
	}
}

// setOffline adds or removes the TAP from the offline set.
func (n *hostNet) setOffline(ctx context.Context, tap string, offline bool) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.taps == nil {
		n.taps = map[string]tapInfo{}
	}
	info := n.taps[tap]
	info.Offline = offline
	n.taps[tap] = info
	if offline {
		_, err := n.run(ctx, "", "nft", "add", "element", "inet", nftTable, nftOfflineSet, "{", tap, "}")
		return err
	}
	// Deleting a missing element fails; that's fine.
	_, _ = n.run(ctx, "", "nft", "delete", "element", "inet", nftTable, nftOfflineSet, "{", tap, "}")
	return nil
}

// networkConfig is the cloud-init network-config (v2) of a device.
func networkConfig(mac string, guest, gateway netip.Addr, dns []string) []byte {
	var b strings.Builder
	b.WriteString("version: 2\nethernets:\n  nic0:\n")
	fmt.Fprintf(&b, "    match:\n      macaddress: \"%s\"\n", mac)
	fmt.Fprintf(&b, "    set-name: eth0\n    dhcp4: false\n    dhcp6: false\n    addresses: [\"%s/30\"]\n", guest)
	fmt.Fprintf(&b, "    routes:\n      - to: 0.0.0.0/0\n        via: %s\n", gateway)
	if len(dns) > 0 {
		quoted := make([]string, len(dns))
		for i, d := range dns {
			quoted[i] = `"` + d + `"`
		}
		fmt.Fprintf(&b, "    nameservers:\n      addresses: [%s]\n", strings.Join(quoted, ", "))
	}
	return []byte(b.String())
}
