# microvm driver

Linux guests as microVMs on [Firecracker](https://github.com/firecracker-microvm/firecracker) or [Cloud Hypervisor](https://github.com/cloud-hypervisor/cloud-hypervisor): KVM, one VMM process per device, no QEMU, no libvirt. Meant for throwaway CI shells and short-lived sandboxes: creating a device takes a copy of a raw disk (sparse, reflinked where the filesystem can) and starting a VMM takes tens of milliseconds. The guest is a normal cloud image (cloud-init, systemd), so SSH is reachable a few seconds after the power-on.

Status: x86_64 only. Tested for real with Firecracker v1.18.0 and Cloud Hypervisor v55.0 on Debian 13 (kernel 6.12), Debian 13 cloud image (all three boot variants below; Ubuntu 24.04 cloud image with Firecracker: boot, SSH, network policy, adoption, backup, restore): create, boot, SSH, network policies, backup (running device paused), restore, restore into a new device (new address), export-style round trip, image capture, disk/CPU/RAM resize while stopped, graceful stop, re-adoption of running VMMs by a new driver instance, destroy. Not tested: arm64, the jailer, other distributions' images, hosts with firewalld/ufw.

| | Firecracker | Cloud Hypervisor |
|---|---|---|
| Boot | uncompressed kernel (`vmlinux`) | UEFI firmware (`CLOUDHV.fd`) booting the image's own kernel, or a kernel directly |
| Devices | virtio-mmio (`pci=off`) | virtio-pci |
| Graceful stop | Ctrl+Alt+Del (the guest reboots, Firecracker exits) | ACPI power button |
| API | HTTP over a unix socket (pause/resume/stop) | HTTP over a unix socket (pause/resume/stop) |

## Host requirements

- Linux x86_64 with `/dev/kvm` (the agent user needs access; running the agent as root is required anyway).
- The agent runs **as root on the host** (or in a privileged container with `network_mode: host`): it creates TAP devices, nftables rules and cgroups. The capability check reports `healthy: false` with the missing piece otherwise.
- `firecracker` and/or `cloud-hypervisor` in `PATH` (or set `firecracker:` / `cloud_hypervisor:` in the config). Static binaries from the official GitHub releases:
  ```bash
  # Firecracker (release tarball contains firecracker-vX.Y.Z-x86_64 and jailer; check the .sha256.txt next to it)
  v=v1.18.0; curl -fsSLO https://github.com/firecracker-microvm/firecracker/releases/download/$v/firecracker-$v-x86_64.tgz
  curl -fsSLO https://github.com/firecracker-microvm/firecracker/releases/download/$v/firecracker-$v-x86_64.tgz.sha256.txt && sha256sum -c firecracker-$v-x86_64.tgz.sha256.txt
  # Cloud Hypervisor (single static binary; compare with the digest GitHub shows for the release asset)
  v=v55.0; curl -fsSLO https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/$v/cloud-hypervisor-static
  ```
- `ip` (iproute2), `nft` (nftables). `iptables` is optional: if Docker's `DOCKER-USER` chain exists, the driver inserts two accept rules there (see Networking). The agent's `PATH` doesn't need `/sbin`: it is searched too.
- `qemu-img`: to convert `qcow2` template images to raw disks (raw images need nothing), and for image capture (without it captures are raw).
- `debugfs` (e2fsprogs): to seed cloud-init into the guest's ext4 root filesystem (kernel boot, the default for Firecracker).
- Kernel and firmware files, see Boot below. The agent downloads them like images (`https://`, sha256 verified, cached); the template parameters carry the URLs.
- The Dockerfile of this repo contains `ip`, `nft`, `iptables`, `debugfs` and `qemu-img`, but not the VMM binaries; in a container the agent additionally needs `privileged: true`, `network_mode: host`, `/dev/kvm`, and a writable `/sys/fs/cgroup` for CPU caps.
- Memory: a device needs its `ram_mb` plus about 10-30 MB VMM overhead; the guest's memory is allocated lazily (a 512 MB Debian guest has about 270-420 MB resident after boot).

## Config

```yaml
drivers:
  microvm:
    backend: firecracker                # default backend (templates/specs can override): firecracker | cloud-hypervisor
    # firecracker: /usr/local/bin/firecracker
    # cloud_hypervisor: /usr/local/bin/cloud-hypervisor
    # kernel: /var/lib/tb-agent/microvm/vmlinux           # default kernel when a template has none
    # firmware: /usr/share/cloud-hypervisor/CLOUDHV.fd    # default firmware when a template has none
    # subnet: 10.77.0.0/16              # one /30 per device (16384 devices)
    # dns: [1.1.1.1, 9.9.9.9]           # resolvers handed to the guests
    # storage_dir: /var/lib/tb-agent/microvm/devices
    # cgroup_root: /sys/fs/cgroup/tossbox-microvm         # cgroup v2, for cpu_cap_percent
    # stop_timeout: 30s                 # graceful shutdown, then SIGTERM/SIGKILL
    # docker_user_chain: true           # let device traffic through Docker's FORWARD policy
```

Per device (template or spec params, spec wins): `microvm.backend`, `microvm.boot`, `microvm.kernel`, `microvm.firmware`, `microvm.root`, `microvm.cmdline`, `microvm.seed`. Only `backend`, `boot`, `root`, `cmdline` and `seed` may come from the spec: `microvm.kernel`, `microvm.firmware` and their `_sha256` name files on the node (a host path or a URL for the agent to fetch) and are read from the template only (see tb-templates `docs/FORMAT.md`).

## Boot

A device boots in one of two ways, decided when it is created and stored with the device:

- **Kernel (direct boot):** Firecracker always, Cloud Hypervisor with `microvm.boot: kernel`. The VMM loads an uncompressed kernel (`vmlinux`) and starts it with `console=ttyS0 reboot=k panic=1 root=/dev/vda1 rootfstype=ext4 rw random.trust_cpu=on fstab=no` (+ `pci=off` for Firecracker, + `microvm.cmdline`). `fstab=no`: cloud images mount their EFI partition (vfat) from fstab, which stock microvm kernels cannot, and systemd would drop into emergency mode. The kernel must have virtio-blk, virtio-net, ext4 and cgroups built in; the Firecracker CI kernels do. The templates use `vmlinux-6.18.65` from the Firecracker CI artifacts: the older 6.1 kernel cannot mount the root filesystem of current Debian images (ext4 `orphan_file`). The image's own kernel modules are not used, so things that need modules (some netfilter, Docker-in-guest) are missing.
- **Firmware:** Cloud Hypervisor with `CLOUDHV.fd` (edk2, from the cloud-hypervisor/edk2 releases) boots the image's own GRUB and kernel, with all its modules. Slower to boot (a few seconds more) but behaves like a normal VM, and ACPI power-button shutdown works. `hypervisor-fw` (rust-hypervisor-firmware) cannot boot Debian images (their shim needs MOK variables it does not provide).

The device's disk is a raw copy of the template image (qcow2 images are converted once and cached in `<data>/base/`, then reflink/sparse copied per device) grown to `storage_gb`; a cloud-init `growpart` step grows the partition at boot. The image must have its root filesystem on `microvm.root` (default `/dev/vda1`, GPT).

## Provisioning

The shared cloud-init seed (hostname, user with the generated password and sudo, SSH keys, password SSH) plus a static `network-config` for the device's address. Two ways to deliver it:

- `microvm.seed: inject` (default for kernel boot): NoCloud only accepts seed *disks* with vfat or iso9660, which microvm kernels lack. The driver therefore writes the files into `/var/lib/cloud/seed/nocloud/` of the guest's ext4 root filesystem with `debugfs` (offline, no mounting, partition found through the GPT). No seed disk exists. The filesystem belongs to the guest (after a restore: to whoever made the backup), so when the agent is root `debugfs` runs as `nobody` (uid 65534) with the disk, the script and the seed files passed as inherited descriptors; the disk file is owned by that user only for the duration of the call. The same applies when restoring into another network slot, which re-seeds the restored disk.
- `microvm.seed: iso` (default for firmware boot): a `cidata` ISO attached as second disk.

Readiness is the agent core's SSH check against the device's address. Services: `ssh`, `http`, `https` (no VNC). The qemu guest agent is not installed.

## Networking

Each device gets a TAP interface `tbm<slot>` and a routed `/30` out of `subnet` (host side `.1` on the TAP, guest `.2`, static via cloud-init `network-config`, MAC derived from the device id). The guest's internal IP is the address the agent forwards ports to. No bridge, no DHCP server, no ARP between devices.

`nftables` (table `inet tossbox_microvm`, priority -10, recreated if something flushes it; a 30 s watchdog checks while devices run) enforces:

- **Device to node:** everything a device sends to the node itself is dropped, except replies on connections the node started (the agent's SSH check and port forwards).
- **Device to device:** forwarding between TAPs is dropped; nothing from outside is forwarded into the subnet except replies.
- **`internet` policy:** forwarded traffic is allowed and masqueraded (`ip tossbox_microvm_nat`), except to private and special ranges (`0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24, 192.168/16, 198.18/15, 224/3`). That includes the node's LAN and the device subnet itself.
- **Forwarding is default-deny per TAP:** traffic from a device is accepted only if it is IPv4 (everything else, including IPv6, is dropped; the TAP has IPv6 disabled), its source address is the device's own (a set of `tap . address` pairs, so a guest cannot spoof another address even with loose `rp_filter`), the device is not offline and the destination is not a private range; replies and nothing else may go into a device. The ruleset is replaced in one nft transaction together with the current set elements. Every 5 s, while devices run, the agent compares the chains (hash of what `nft list chain` printed after creation) and the contents of the offline and address sets with what it registered and recreates everything on any difference (flushed ruleset, deleted table, removed rule or element).
- **`offline` policy:** the TAP is in the `offline` set and nothing at all is forwarded. Switching the policy of a running device takes effect immediately (the spec's policy is applied on every `Ensure`). Since there is no DNS and no internet, cloud-init cannot install packages: templates with `cloudinit.packages` need `internet`, and the default `rsync` install of the shared seed silently fails.
- IPv4 forwarding is switched on (`net.ipv4.ip_forward=1`) when it is off. The guests have no IPv6 route.
- Docker sets the `FORWARD` policy to `DROP`; an accept in another nftables table does not override that. If an `iptables` binary and a `DOCKER-USER` chain exist, the driver inserts `-i tbm+ -j ACCEPT` and an `-o tbm+` established/related rule there (`docker_user_chain: false` disables this; do it yourself then). Other firewall managers (firewalld, ufw) with a default-drop forward policy need an equivalent allow for `tbm+`.

## Processes, CPU cap, adoption

One VMM process per device, started in its own session with stdout/stderr (the guest's serial console) in `<device>/vmm.log`, `vmm.pid` and `vmm.sock` next to it. A new driver instance (agent restart) **adopts** running VMMs: the pid file counts only if that process's command line contains the device's socket path. Each VMM is moved into its own cgroup `<cgroup_root>/<device>` (capped or not), outside the agent's service unit, and `deploy/tb-agent.service` sets `KillMode=process`, so systemd stops only the agent on restarts and upgrades (not `KillMode=mixed`, which kills the rest after a timeout). If cgroup v2 is not writable the VMMs stay in the agent's cgroup and only `KillMode=process` protects them; in a container, restarting the container ends all devices (the reconciler restarts them afterwards, like after a host reboot; disks are crash consistent).

`cpu_cap_percent` is a cgroup v2 `cpu.max` of that share of the node's cores on `<cgroup_root>/<device>`. If cgroup v2 isn't writable the device runs uncapped and says so in its status message. No jailer: the VMMs run as root with the device directory as working directory; the jailer's chroot/seccomp/uid isolation would additionally need per-device staging of disk, kernel and TAP ownership. Firecracker's built-in seccomp filters are on. Disk images come from `qemu-img convert -f qcow2 -O raw` of checked images (qcow2 files naming a backing or data file are refused) and image captures use `-f raw`: the guest disk is raw even if a guest wrote a qcow2 header into it.

Graceful stop (`power: stopped`): Firecracker Ctrl+Alt+Del / Cloud Hypervisor power button, then after `stop_timeout` SIGTERM and SIGKILL. A guest kernel without `CONFIG_ACPI_BUTTON` (the Firecracker CI kernels) ignores the power button under Cloud Hypervisor: such devices always wait for the timeout; use firmware boot or Firecracker there. Measured: Firecracker 1.2 s, Cloud Hypervisor with the Debian kernel 3.5 s.

## Backups, artifacts, images, resize

- **Backups:** a copy of `disk.raw` (sparse/reflink; plus `seed.img` for ISO seeds) and `meta.json` (backend, boot mode, root device, seed format, the guest address it was configured for). A running VM is **paused** through the VMM API while the files are copied (crash consistent) and resumed. Restore stops the VMM, replaces the files and leaves starting to the core.
- **Artifacts:** the backup directory is self-contained (`data/disk.raw`, `meta.json`); the artifact backend is `firecracker` or `cloud-hypervisor` and restores only into the same backend (kernel/firmware come from the template of the new device). Restoring into a device with another address or MAC (another node, new device) writes a new cloud-init seed for the new instance: network config only, `ssh_deletekeys: false`, so the users, keys and host keys of the backup are kept. New devices from an artifact skip the image download and the provisioning seed; the disk is grown to `storage_gb`.
- **Image capture:** copies the disk (paused) or a backup's disk, converts it to qcow2 (raw without `qemu-img`) and generalizes it with `virt-sysprep` if installed (otherwise the note says it was not). Templates can use `artifact:<id>` images: booted like any raw/qcow2 image.
- **Resize:** vCPUs, RAM and CPU cap are changed in the device state and used at the next start; the disk file is grown (never shrunk) while the device is stopped; the guest grows its partition at boot (cloud-init `growpart`). No live resize: neither VMM resize path is wired up.
- **Password reset:** not supported (`password_reset` is not reported). The guest user's password is set by cloud-init at first boot; changing it later would need a way into the guest that the VMMs don't have (no guest agent, no console input).

## Measurements

Debian 13 cloud image, 1 vCPU, 512 MB, on a busy 5 GB / 4 vCPU node (other jobs running), numbers are from single runs and noisy:

| | Firecracker (CI kernel 6.18) | Cloud Hypervisor, kernel boot | Cloud Hypervisor, CLOUDHV.fd |
|---|---|---|---|
| TAP + firewall + VMM spawn until the API answers | 80-90 ms | 80-90 ms | 80-90 ms |
| `Ensure` of a new device (copy of the cached raw disk, seed, start VMM) | 0.3-3.4 s (the sparse disk copy dominates) | 3.4 s | 0.5 s |
| Power-on to SSH banner, existing device | 4.2-7.4 s | 8.7 s | 12.5 s |
| First boot incl. create to SSH banner | 8.3-10.6 s | 8.9 s | 12.7 s |
| Guest RSS after boot (512 MB guest) | 266-277 MB | 319 MB | 420 MB |
| Backup of a running device (1 GB used) | 0.5-0.9 s | 0.6 s | 0.7 s |

The kernel reaches PID 1 within about one second; what follows is the stock Debian userspace and cloud-init, which is where most of the time goes. A purpose-built rootfs (no cloud-init, fixed key) would boot in well under a second but is not what the templates use.

## Dashboard / template notes

Templates `debian-13-microvm` and `ubuntu-24-04-microvm` (tb-templates) carry the images, kernel and firmware URLs. The driver name is `microvm`; capabilities report `backends: [firecracker, cloud-hypervisor]` (installed ones), `network_policies: [internet, offline]`, `backups`, `backup_artifacts`, `image_capture`, and `resize: {cpu_ram, disk}`.

## Sources (verified 2026-12-17)

- Firecracker: `docs/getting-started.md`, `src/firecracker/swagger/firecracker.yaml` (PATCH `/vm`, PUT `/actions` `SendCtrlAltDel`, `--config-file`), CI artifacts `s3://spec.ccfc.min/firecracker-ci/`.
- Cloud Hypervisor: `docs/api.md` (`vm.pause`, `vm.resume`, `vm.power-button`, `vmm.ping`), `docs/uefi.md`, CLI `--disk path=...,image_type=raw` (required for raw images since v36), cloud-hypervisor/edk2 releases.
- cloud-init: `DataSourceNoCloud` (seed directory `/var/lib/cloud/seed/nocloud`; labelled seed devices must be vfat or iso9660).
