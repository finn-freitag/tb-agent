# Public addresses

VMs can have real IPv4 and IPv6 addresses: routed to them, configured inside the guest, no NAT. Addresses come from pools you define in the dashboard (**Admin → IP pools**), for example a prefix of your own AS. Each device has an inbound firewall that is edited in the dashboard and enforced on the node.

Supported by the **libvirt** driver on Linux nodes (`qemu:///system`).

```
 internet ── your router / BGP ── node ── tbp… (TAP) ── eth1 in the VM: 203.0.113.5
                                   └───── virbr0 ───── eth0 in the VM: internal, port forwards
```

The VM keeps its internal NIC. The gateway's host names and forwarded ports work as before. Outbound traffic leaves with the public address.

## 1. Enable it on the node

```yaml
# node.yaml
public_addresses:
  enabled: true
```

The agent needs root, `ip` and `nft`, and the host's network. In Docker that means `network_mode: host` and `privileged: true`. `tb-agent check` shows `publicAddresses: true` for the libvirt driver, or the reason in `message`.

The agent switches on IP forwarding (`net.ipv4.ip_forward`, `net.ipv6.conf.all.forwarding`) when the first device gets an address. Interfaces with `accept_ra=1` are set to `2`, so the node keeps its own IPv6 default route.

## 2. Get the prefix to the node

TossBox does not speak BGP. It does the last hop: for every **running** device the node has a host route (`203.0.113.5/32`, `2001:db8:100:5::/64`) with route protocol **217**. How the prefix reaches the node is up to you:

### One node: static route

On your router, route the pool to the node:

```
ip route add 203.0.113.0/24 via <node>
ip -6 route add 2001:db8:100::/48 via <node>
```

Add a blackhole route for the pool on the node, or packets to unassigned addresses bounce between node and router:

```
ip route add blackhole 203.0.113.0/24
ip -6 route add blackhole 2001:db8:100::/48
```

### Several nodes: announce the host routes (BIRD)

The nodes announce their devices' host routes to your router over iBGP or OSPF. A device that moves to another node takes its address along. BIRD 2/3 on each node:

```
protocol kernel {
  learn;                       # import routes other programs created
  ipv4 { import where krt_source = 217; export all; };
}
protocol kernel {
  learn;
  ipv6 { import where krt_source = 217; export all; };
}
protocol device {}
protocol bgp router1 {
  local as 64500;              # your ASN: iBGP
  neighbor 198.51.100.1 as 64500;
  ipv4 { import all; export where krt_source = 217; next hop self; };
  ipv6 { import all; export where krt_source = 217; next hop self; };
}
```

With FRR use `redistribute kernel` and a route map.

The internet doesn't accept prefixes longer than /24 (IPv4) or /48 (IPv6). Announce the whole prefix at your edge, and keep the host routes inside your network.

### The node is the edge router

If the node itself has the BGP session with your upstream, announce the aggregate from it. The blackhole route also makes the prefix exist when no device runs:

```
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp upstream {
  local as 64500; neighbor 192.0.2.1 as 64501;
  ipv4 { import all; export where source = RTS_STATIC; };
}
```

### Prefix through a tunnel (homelab)

If the prefix is announced by a VPS and reaches you through WireGuard or GRE, replies must go back through the tunnel, because your ISP drops packets with foreign source addresses. Put a default route through the tunnel into a table of its own and name it:

```
ip route add default dev wg0 table 100
ip -6 route add default dev wg0 table 100
```
```yaml
public_addresses:
  enabled: true
  route_table: 100
```

Only traffic from public addresses uses the table. Specific routes of the main table still win (devices on the same node, your networks). With WireGuard set `Table = off`, and `AllowedIPs = 0.0.0.0/0, ::/0` on the node's side.

### Addresses in the node's own network (on-link pools)

Some hosters put extra addresses into the node's Ethernet segment instead of routing them. Mark the pool as **on-link**: the node then answers ARP and NDP for the addresses of its running devices on `uplink` (default: the interface of the default route). The pool's gateway is the real router. Only single addresses work, no IPv6 prefixes per device. Hosters that filter by MAC address see the node's MAC.

## What the guest gets

| Guest | |
|---|---|
| Linux with cloud-init | configured automatically: `eth0` internal (DHCP), `eth1` public. Changes apply when the device is stopped and started; the dashboard offers the restart |
| Windows, BSD, ChromeOS, devices restored from another device's backup | the address is routed and the NIC is there; set the address in the guest yourself (the dashboard shows address, prefix length and gateway) |

cloud-init applies the network configuration on every boot, so manual changes to its files in the guest don't last. Devices created by an agent before this feature need two restarts for their first address.

IPv4 guests use the pool's gateway address and prefix length. IPv6 guests use the gateway `fe80::1`. With a pool that hands out prefixes, the whole prefix (e.g. a /64) is routed to the VM, for containers or a VPN inside it.

## Firewall

nftables table `inet tossbox_public`, rewritten as a whole on every change and restored within 30 seconds if something flushes it:

- **Inbound:** the device's rules, first match wins, then its default (drop). Replies always pass. Changes are live, without a restart.
- **Anti-spoofing:** a device can only send from its own addresses.
- **Private networks and the node** can't be reached from public addresses (RFC 1918, CGNAT/Tailscale, link-local, ULA, plus `deny_nets`). The node's LAN may have *global* IPv6 addresses: add that prefix to `deny_nets`. Clients in private networks may connect to devices.

The rules cover the public addresses only. Forwarded ports use the IP allowlist of the device.

An `accept` in this table doesn't override a drop in another one. The agent adds accept rules for `tbp+` to Docker's `DOCKER-USER` chain. With ufw or firewalld, allow forwarding from and to `tbp*` interfaces there.

## Troubleshooting

```
ip route show proto 217; ip -6 route show proto 217    # routes of running devices
nft list table inet tossbox_public                     # firewall
ip rule                                                # 5200/5201: route_table
ip neigh show proxy                                    # on-link addresses
tcpdump -ni tbp…                                       # traffic of one device
```
