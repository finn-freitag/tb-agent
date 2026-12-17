# lxc driver

Linux system containers, and optionally Incus VMs, through the [Incus](https://linuxcontainers.org/incus/) REST API on its unix socket.

For virtual machines see the dedicated [incus-vm](incus-vm.md) driver (same code, `type=virtual-machine`).

Status: tested against Incus 6.0.5 on Ubuntu 26.04 (Debian 13 and Alpine 3.24 cloud containers: boot, cloud-init, SSH through the gateway, delete).

**Storage limit:** the root disk `size` is only enforced by storage pools that support quotas (zfs, btrfs, lvm). On a `dir` pool (what `incus admin init --minimal` creates) the container sees the whole host filesystem.

**Network isolation:** see `isolate_ports` below and `deploy/host-isolation.sh`.

**Nesting:** Ubuntu 24.04+ hosts set `kernel.apparmor_restrict_unprivileged_userns=1`. systemd 257+ inside a container then hangs at boot (services stuck in `(sd-mkuserns)`, no DHCP lease) unless `security.nesting=true`. The driver therefore sets it on every container by default; override it via `container_config`.

## Config

```yaml
drivers:
  lxc:
    socket: /var/lib/incus/unix.socket
    project: default
    storage_pool: default
    profiles: [default]           # must provide a NIC (e.g. incusbr0)
    remotes:                      # used by incus:<remote>:<alias> image URLs
      images: https://images.linuxcontainers.org
    allow_vms: false              # allow templates with param lxc.type=virtual-machine
    stop_timeout: 30s
    container_config:             # extra Incus config for every container
      security.nesting: "true"    # default; needed by systemd 257+ on Ubuntu hosts
    isolate_ports: true           # default; devices can't reach each other
```

**Offline policy:** containers boot on the normal network first, so cloud-init can install packages (the SSH server). Once `/run/cloud-init/result.json` exists (or after `offline_provision_timeout`, default 15m), the agent moves their NICs to `tb-incus-off` (no NAT, no DNS) and restarts them.

**Isolation:** with `isolate_ports` (default), the driver copies the profiles' bridged NICs onto each instance with `security.port_isolation=true`. Devices on `incusbr0` then reach the host and the internet, but not each other (tested on Incus 6.0.5). macvlan or physical NICs can't be isolated this way and are left to the profile.

The agent needs access to the Incus socket (member of the `incus-admin` group, or mount the socket when running in a container).

## Mapping

- **Image:** `incus:images:debian/13/cloud` becomes source `{type: image, protocol: simplestreams, server: <remote URL>, alias: debian/13/cloud}`. Use `/cloud` variants: they contain cloud-init.
- **Provisioning:** `cloud-init.user-data` gets the shared `internal/cloudinit` Linux user data (hostname, default user with the generated password, SSH keys, password SSH login).
- **Resources:**
  - `limits.cpu` = vcpus
  - `limits.memory` = `<ram_mb>MiB`
  - root disk device `size` = `<storage_gb>GiB` in `storage_pool`
  - CPU cap % = `limits.cpu.allowance: "<cores×pct>ms/100ms"`. This is a hard limit expressed as a share of all host cores, and applies to containers only.
- **Ownership:** config keys `user.tossbox.device` and `user.tossbox.driver=lxc`. The instance name is `tb-<id>`.
- **Internal IP:** first global IPv4 from `GET /1.0/instances/<name>/state` (eth0 / enp5s0 preferred). Storage used comes from `disk.root.usage`.
- **Async operations** are awaited via `GET /1.0/operations/<id>/wait`.
- **Services:** ssh, http, https. vnc is offered only when `allow_vms` is set.

## Backups, artifacts, images, resize

- **Backups** are Incus snapshots `tb-backup-<id>` (instance frozen while taken).
- **Backup artifacts:** the snapshot is copied into a temporary instance `tb-<device>-xfer`, which is exported as an Incus backup (`instance_only`, uncompressed; the artifact is zstd compressed) into `data/instance.tar` (+ `data/meta.json` with the instance type, which is also the artifact backend: `container` or `virtual-machine`). Imports first **rewrite the tarball**: `backup/index.yaml` and `backup/<type>/backup.yaml` are rebuilt from allowlists (instance config keeps only `image.*`, a few `volatile.*` identity keys, `security.secureboot` and `cloud-init.user-data`; devices, profiles, pool and volume config are replaced by the spec's own root disk and the node's profiles; no `raw.*`, `security.privileged`, idmaps, host disk devices, snapshots); everything else in the tar is copied unchanged (disk images of any size, PAX sizes), entries outside `backup/`, links out of the archive, device nodes, sparse/global headers and a missing `index.yaml` are refused. The tarball may be gzip, bzip2, xz, zstd or plain; the rewritten one is gzip. Then the instance is created from it and the spec's Tossbox keys, profiles, limits, root size, NICs (isolated or directly on the offline network, new MAC addresses) and GPU. cloud-init's instance id comes with the backup, so the guest is not provisioned again. If anything fails after the import, the imported instance is deleted; an existing instance is only renamed aside (`tb-<device>-old`) until the new one is configured, and put back on failure (or on the next import attempt after a crash). Incus can't move snapshots between instances: restoring an existing device from an artifact drops its local backups.
- **Image capture:** the instance (or a backup snapshot; a running instance is snapshotted first) is published as an Incus image and exported as a unified tarball (`data/image.tar`, artifact format `tar`). It is not generalized offline. `artifact:<id>` template images are imported into the Incus image store once (alias `tb-artifact-<id>`). Split images (separate rootfs) are not supported.
- **Resize:** `limits.cpu`, `limits.memory`, `limits.cpu.allowance` and the root disk size are patched; Incus applies them to running instances. Shrinking or growing beyond what the storage pool supports fails with `resize_error`.

## Sources (verified 2026-11-22)

- lxc/incus `doc/rest-api.yaml`: `/1.0/instances`, `/1.0/instances/{name}/state`, `/1.0/operations/{id}/wait`, `InstanceSource`
- lxc/incus `doc/config_options.txt`: `cloud-init.user-data`, `limits.cpu`, `limits.cpu.allowance` (`50%` is a soft limit, `25ms/100ms` a hard one, containers only), `limits.memory`
