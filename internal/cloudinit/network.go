package cloudinit

import (
	"strings"

	"gopkg.in/yaml.v3"
)

// PublicNIC is a NIC with static, routed public addresses.
type PublicNIC struct {
	MAC string
	// Addresses in CIDR notation as the guest configures them.
	Addresses []string
	// Gateway4 / Gateway6 are the default gateways ("" = no route). They must
	// be reachable without extra routes: in the subnet of the first address
	// of the family, or link-local.
	Gateway4, Gateway6 string
}

// NetworkConfig renders a cloud-init network-config for a VM whose first NIC
// gets its address by DHCP. A public NIC (nil = none) becomes eth1 and is
// preferred for the default routes, so the guest talks to the internet with
// its public addresses; the DHCP NIC stays the way to the node.
//
// It is version 1 on purpose: a version 2 config with IPv4 and IPv6 routes
// crashes cloud-init's NetworkManager renderer (24.4; all routes are attached
// to the first address), gateway4/gateway6 are deprecated, and the DHCP
// metric is ignored by NetworkManager. Here every subnet carries its own
// default route with a metric below everyone's DHCP default.
func NetworkConfig(dhcpMAC string, pub *PublicNIC) []byte {
	type m = map[string]any
	nics := []any{m{"type": "physical", "name": "eth0", "mac_address": dhcpMAC, "subnets": []any{m{"type": "dhcp4", "metric": 1000}}}}
	if pub != nil {
		gw := map[string]string{"static": pub.Gateway4, "static6": pub.Gateway6}
		net := map[string]string{"static": "0.0.0.0", "static6": "::"}
		var subnets []any
		// IPv4 first: some renderers put the extra addresses of a family
		// after its first one.
		for _, typ := range []string{"static", "static6"} {
			for _, a := range pub.Addresses {
				if strings.Contains(a, ":") != (typ == "static6") {
					continue
				}
				s := m{"type": typ, "address": a}
				if gw[typ] != "" {
					s["routes"] = []any{m{"network": net[typ], "prefix": 0, "gateway": gw[typ], "metric": 50}}
					gw[typ] = "" // once per family
				}
				subnets = append(subnets, s)
			}
		}
		nics = append(nics, m{"type": "physical", "name": "eth1", "mac_address": pub.MAC, "accept-ra": false, "subnets": subnets})
	}
	b, _ := yaml.Marshal(m{"version": 1, "config": nics})
	return b
}
