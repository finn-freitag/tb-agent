//go:build linux

package microvm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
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

// firewallRules renders the nftables ruleset: input from devices is
// dropped (they don't get to talk to the node itself), devices can't reach
// each other, nothing outside can be routed into them, offline devices
// can't send anything forwarded and "internet" devices can't reach private
// networks. Masquerading lives in its own ip table.
func firewallRules(subnet netip.Prefix) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\n", nftTable, nftTable)
	fmt.Fprintf(&b, "table ip %s\ndelete table ip %s\n", natTable, natTable)
	fmt.Fprintf(&b, "table inet %s {\n", nftTable)
	fmt.Fprintf(&b, "  set %s { type ifname; }\n", nftOfflineSet)
	// Priority -10: before the node's own filter chains (priority 0).
	b.WriteString("  chain input {\n    type filter hook input priority -10; policy accept;\n")
	fmt.Fprintf(&b, "    iifname \"%s*\" ct state established,related accept\n    iifname \"%s*\" drop\n  }\n", tapPrefix, tapPrefix)
	b.WriteString("  chain forward {\n    type filter hook forward priority -10; policy accept;\n")
	fmt.Fprintf(&b, "    oifname \"%s*\" ct state established,related accept\n    oifname \"%s*\" drop\n", tapPrefix, tapPrefix)
	fmt.Fprintf(&b, "    iifname @%s drop\n", nftOfflineSet)
	fmt.Fprintf(&b, "    iifname \"%s*\" ip daddr { %s } drop\n  }\n}\n", tapPrefix, strings.Join(privateRanges, ", "))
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
}

// ensureFirewall (re)creates the ruleset if it is missing, enables IPv4
// forwarding and opens Docker's FORWARD chain for device traffic. Cheap when
// everything is in place. It reports whether the ruleset was (re)created, in
// which case offline TAPs have to be added to the set again.
func (n *hostNet) ensureFirewall(ctx context.Context) (created bool, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, err := n.run(ctx, "", "nft", "list", "table", "inet", nftTable); err != nil {
		if _, err := n.run(ctx, firewallRules(n.subnet), "nft", "-f", "-"); err != nil {
			return false, fmt.Errorf("microvm: firewall: %w", err)
		}
		created = true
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

// createTap (re)creates the device's TAP with the host side address.
func (n *hostNet) createTap(ctx context.Context, tap string, host netip.Addr) error {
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
	return nil
}

func (n *hostNet) deleteTap(ctx context.Context, tap string) {
	_, _ = n.run(ctx, "", "nft", "delete", "element", "inet", nftTable, nftOfflineSet, "{", tap, "}")
	_, _ = n.run(ctx, "", "ip", "link", "del", tap)
}

// setOffline adds or removes the TAP from the offline set.
func (n *hostNet) setOffline(ctx context.Context, tap string, offline bool) error {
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
