# incus-vm driver

Linux virtual machines (QEMU/KVM, started and managed by [Incus](https://linuxcontainers.org/incus/)) through the Incus REST API on its unix socket. It is the lxc driver with `type=virtual-machine`: same client, config keys, network isolation, backups, artifacts and image capture. Read [lxc.md](lxc.md) first.

Use it when a guest needs its own kernel (Docker, nested virtualization, kernel modules) but you want Incus' image servers, storage pools and networks instead of libvirt.

## Config

```yaml
drivers:
  incus-vm:
    socket: /var/lib/incus/unix.socket
    project: default
    storage_pool: default
    profiles: [default]           # must provide a NIC (e.g. incusbr0); the default profile also has the root disk
    remotes:
      images: https://images.linuxcontainers.org
    stop_timeout: 30s
    isolate_ports: true
```

`lxc` and `incus-vm` can run side by side on one node (config keys `user.tossbox.driver` keep their instances apart). `allow_vms` and `container_config` have no meaning here.

The agent needs access to the Incus socket. The host needs `/dev/kvm`, `qemu-system-x86`, `qemu-utils` and OVMF (`apt install incus qemu-system-x86 qemu-utils ovmf`) and, on Debian 13, `qemu-system-modules-spice`: without it every VM fails to start with "Perhaps you want to install qemu-system-modules-spice package?".

Status: tested against Incus 6.0.4 on Debian 13 (boot of `images:debian/13/cloud` and of the plain Debian 13 genericcloud qcow2, SSH, backup, export, restore of the export into a new device, image capture, resize, delete).

## Images

| `images.incus-vm.url` | Meaning |
|---|---|
| `incus:<remote>:<alias>` | VM variant of an image on a simplestreams server, e.g. `incus:images:debian/13/cloud`. Use the `/cloud` variants: they contain cloud-init and the `incus-agent`. Secure Boot is on by default (Incus images ship signed shims; Arch needs `incus_vm.secureboot: "false"`). |
| `artifact:<id>` | Image captured from a device of this driver (see below). |
| `https://.../image.qcow2` (archives are unpacked by the image cache) | Plain cloud image. The agent downloads it through its image cache and imports it **once** into the Incus image store (alias `tb-img-<hash of url+sha256>`, Secure Boot disabled for it). Such images have no `incus-agent`, so the driver supplies cloud-init data as a NoCloud seed ISO on a second disk (`<data_dir>/tb-<id>-cidata.iso`, deleted with the device) and finds the VM's IP in the DHCP leases of its managed bridge. Needs an Incus daemon that can read `data_dir` (agent in a container: mount it at the same path on the host). |

Template params:

- `incus_vm.secureboot: "false"`: set `security.secureboot=false` (Alpine, Arch, other images whose kernel/shim isn't signed).
- `incus_vm.packages` / `lxc.packages`: packages for first boot (default `openssh-server`; the `/cloud` images ship without an SSH server).
- `incus_vm.config.<key>`: extra Incus instance config, restricted to `limits.*`, `security.*` and `boot.*` keys.
- `cloudinit.packages`, `cloudinit.script`: as for libvirt.

## Behaviour

- **Provisioning:** for Incus images, the shared cloud-init user data goes into `cloud-init.user-data` (the incus-agent hands it to cloud-init). For imported plain images, see above.
- **Resources:** `limits.cpu`, `limits.memory`, root disk `size`. CPU caps (`cpu_cap_percent`) are not supported for VMs.
- **Network policy:** `internet` and `offline`, as for lxc (provision online, then move to `tb-incus-off`). `offline` needs an Incus image with the `incus-agent` (the driver watches cloud-init through it); imported plain images refuse it with an error. Tested with `images:debian/13/cloud`: no route to the internet afterwards (DNS may still be answered if a resolver on the host listens on the bridge address, as for lxc).
- **Internal IP:** from the instance state (needs the `incus-agent`); without it from the DHCP leases of the NIC's managed network.
- **Password reset:** `chpasswd` through the incus-agent (images with the agent only).
- **Backups / artifacts / image capture:** as for lxc (snapshot `tb-backup-<id>` with the VM frozen = paused; export as an Incus backup tarball, gzip compressed because a VM's raw disk is mostly zeros; image capture publishes a stopped VM, or a copy of the backup snapshot, as an Incus image; publishing a snapshot directly leaves a read-only mount behind on dir pools). Artifact backend is `virtual-machine`. Restoring an artifact into a device of an imported plain image keeps its `security.secureboot=false`.
- **Resize:** CPU, RAM and disk are patched on the instance and take effect on the next boot (never live); the disk only grows.
- **Console / VNC:** not offered. Incus exposes the VM's graphical console only as a SPICE socket (`incus console --type=vga`), which the agent doesn't proxy; use SSH. Serial console access: `incus console <instance>` on the host.
- **GPU:** not supported (would need PCI passthrough).
- **Ownership:** config keys `user.tossbox.device` and `user.tossbox.driver=incus-vm`, instance name `tb-<id>`.
