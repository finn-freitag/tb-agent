# proxmox driver

QEMU VMs (Linux, Windows) on an existing Proxmox VE node or cluster, managed only through the PVE REST API with an API token. No libvirt, no SSH. The agent can run on a PVE node or on any machine that reaches the API.

Status: **untested against a real Proxmox VE**. It is written against the API documentation (<https://pve.proxmox.com/pve-docs/api-viewer/>) and unit tested with a fake PVE API server (`internal/driver/proxmox/fakepve_test.go`). Requires PVE 8.4 or newer (storage content type `import` for disk images).

## Setup on the PVE side

1. Create a user and an API token, no privilege separation needed if the user has the role below, otherwise grant the role to the token too:
   `pveum user add tossbox@pve && pveum user token add tossbox@pve agent --privsep 0`
2. Create a role with: `VM.Allocate VM.Audit VM.Config.CPU VM.Config.Disk VM.Config.HWType VM.Config.Memory VM.Config.Network VM.Config.Options VM.Config.CDROM VM.Config.Cloudinit VM.PowerMgmt VM.Monitor VM.GuestAgent.Audit VM.GuestAgent.Unrestricted VM.Backup VM.Console Datastore.AllocateSpace Datastore.AllocateTemplate Datastore.Audit Sys.Audit SDN.Use Pool.Allocate` (VM.GuestAgent.* exist from PVE 9; on 8.x use `VM.Monitor`) and assign it on `/`: `pveum acl modify / --users tossbox@pve --roles Tossbox`. Add `VM.Config.Network` and `SDN.Use` for the bridge as needed. Firewall changes need `VM.Config.Network`.
3. Enable the **datacenter firewall** (Datacenter > Firewall > Options). Without it network policies are not enforced and the `offline` policy is not offered.
4. Storage: `storage` (default `local-lvm`) needs content `images`; `image_storage` (default `local`) needs `import` and `iso`; `backup_storage` (optional) needs `backup`.
5. Routing: the agent forwards ports to the VM's address, so it must reach the VMs' subnet (bridge `bridge` with DHCP). The address is read through the QEMU guest agent (`network-get-interfaces`); Tossbox templates install `qemu-guest-agent` for this.

## Config

```yaml
drivers:
  proxmox:
    api_url: https://pve1.lan:8006
    token_id: tossbox@pve!agent
    token_secret_file: /etc/tb-agent/pve-token     # or token_secret: <uuid>
    tls_fingerprint: "AA:BB:..."     # SHA-256 of the API certificate (pvenode cert info), or
    # ca_file: /etc/tb-agent/pve-ca.pem   # trust this CA; default: system roots
    nodes: [pve1]                    # nodes devices may run on (most free RAM wins)
    storage: local-lvm               # disks, EFI vars, TPM state
    image_storage: local             # base images (import) and seed ISOs (iso)
    # backup_storage: local          # enables backups (vzdump)
    bridge: vmbr0                    # NIC bridge (with DHCP), optional vlan: 20
    vmid_min: 90000                  # VMIDs Tossbox uses
    vmid_max: 99999
    tag: tossbox                     # marks Tossbox VMs
    # pool: tossbox                  # optional resource pool
    # firewall: true                 # per-VM PVE firewall for network policies
    # allow_private: [192.168.1.53/32]   # extra private destinations for "internet" devices
    # allow_ipv6: false              # true: "internet" devices may use global IPv6 (default: IPv6 dropped)
    # deny_nets: [2001:db8:1::/48]   # extra CIDRs "internet" devices must not reach (your LAN's global v6 prefix!)
    # cloud_init: seed-iso           # or "pve" (PVE's cloud-init drive, simple Linux templates only)
    # cpu_type: host
    # families: [linux, windows]
    # windows: {secure_boot: true, tpm: true, disk_bus: virtio, net_model: virtio}
```

Safety: only VMs with the tag, a `tb-` name and a VMID in the range are ever listed, changed or deleted.

## Mapping

- **VM:** `tb-<device>`, tag `tossbox`, VMID from the range (allocation serialized, collisions retried). The tag `tb-provisioning` is set until creation completed; half-created VMs are recreated.
- **Image:** downloaded by the agent, or by PVE itself for plain https URLs (`POST .../storage/{storage}/download-url`, content `import`), or uploaded (`.../upload`). Uploads carry an exact `Content-Length` (pveproxy rejects chunked request bodies with 501). Cached as `import/tb-base-<hash>.<qcow2|raw>` (hash of image URL and sha256: a moving URL such as `.../latest/...` stays pinned to its first download, like the agent's own image cache and the libvirt driver; pin a new `sha256` or delete the volume to refresh). PVE verifies the download against the template's `sha256` when there is one; without it only TLS protects the image (the agent logs a warning). The base is imported into each VM with `scsi0: <storage>:0,import-from=<volid>`.
- **Provisioning:** `seed-iso` (default) uploads the NoCloud seed (`internal/cloudinit`, all guest profiles, packages, scripts) as `iso/tb-<device>-cidata.iso` and attaches it. `pve` uses PVE's cloud-init drive (`ciuser`, `cipassword`, `sshkeys`, `ipconfig0=dhcp`) for plain cloud-init templates and falls back to the seed otherwise.
- **Windows:** OVMF (`bios=ovmf`, `efidisk0` with pre-enrolled keys for Secure Boot) and `tpmstate0` v2.0 according to `secure_boot` / `tpm`; the golden image needs VirtIO drivers for `disk_bus: virtio`.
- **Network policy:** per-VM PVE firewall (`.../firewall/options`, `.../firewall/rules`): `offline` = `policy_out DROP`, `internet` = outbound allowed except private ranges (RFC 1918, 169.254/16, 100.64/10, fc00::/7, fe80::/10, `deny_nets`; DNS and `allow_private` excepted). MAC filter and NDP are on. The firewall's `dhcp` option is **off** because it lets the guest send UDP 67/68 to any address (a data channel even for `offline` devices); an explicit rule allows the DHCPv4 client to reach `255.255.255.255` only (discover and rebind; unicast renewals fall back to those). **IPv6:** the agent cannot know which global IPv6 prefixes are your LAN, so `internet` devices get no IPv6 beyond NDP unless `allow_ipv6: true`; if you enable it, list your LAN's global prefixes in `deny_nets`. `offline` devices have no IPv6 at all. Inbound traffic is allowed (the agent's forwarded connections); restrict who can reach the VM subnet on your network.
- **Internal IP:** `GET .../agent/network-get-interfaces`, first global address outside loopback/link-local.
- **Password reset:** `POST .../agent/set-user-password` through the guest agent.
- **Resize:** vCPUs, RAM and CPU cap are changed while the VM is stopped; disks grow live (`PUT .../resize`, never shrink).
- **Backups:** vzdump (snapshot mode) into `backup_storage`, restored with `POST /nodes/{node}/qemu` `archive=`. The archive stays on PVE.
- **Not offered:** backup artifacts and image capture. The PVE API cannot download a vzdump archive or a disk image, nor upload an archive, so nothing self-contained can leave the node.
- **Destroy:** `DELETE .../qemu/{vmid}?purge=1&destroy-unreferenced-disks=1`, plus the seed ISO.
