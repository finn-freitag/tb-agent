# docker-qemu driver

Runs one Docker container per VM, with QEMU inside the container:

- **Windows:** [dockur/windows](https://github.com/dockur/windows) (`dockurr/windows`)
- **Linux, BSD and other disk images:** [qemus/qemu](https://github.com/qemus/qemu) (`qemux/qemu`, `qemux/qemu-arm` on arm64 nodes)

Status: tested on a real Docker 29 host (Ubuntu 26.04): Debian, Fedora and Windows 11 (dockurr) guests.

## Requirements

- Docker Engine reachable via its socket.
- `/dev/kvm` and `/dev/net/tun` on the host. The driver passes both into the container together with `NET_ADMIN`, as both projects require.
- If the agent itself runs in a container, mount the Docker socket and the storage dir. Set `host_storage_dir` when the storage dir has a different path on the host.

## Config

```yaml
drivers:
  docker-qemu:
    socket: /var/run/docker.sock
    network: tossbox                # the device's internal IP is the container IP on this network
    storage_dir: /var/lib/tb-agent/docker-qemu/devices
    host_storage_dir: ""            # storage_dir as seen by the Docker daemon
    prepared_dir: /var/lib/tb-agent/docker-qemu/prepared
    windows_image: dockurr/windows
    linux_image: qemux/qemu         # default qemux/qemu-arm on arm64 nodes (templates name the image anyway)
    stop_timeout: 120s
```

## Mapping

| Spec | Container |
|---|---|
| `resources.vcpus` | `CPU_CORES` |
| `resources.ram_mb` | `RAM_SIZE` (`8G` or `1536M`) |
| `resources.storage_gb` | `DISK_SIZE` (`150G`) |
| `resources.cpu_cap_percent` | `NanoCpus` (cap as a share of all host cores) |
| Windows user / password | `USERNAME` / `PASSWORD` (dockur creates the account during the unattended install) |
| Windows product key (own key or pool) | `KEY` |
| hostname | `HOST` (Windows computer name) and container hostname |
| `ssh` service on Windows | `COMMAND` installs and starts the OpenSSH server at the end of the install |
| per device storage | `<storage_dir>/<id>/storage` bind mounted to `/storage` |
| labels | `tossbox.device=<id>`, `tossbox.driver=docker-qemu`, `tossbox.template` |

**Network:** by default the containers join the Docker network `tossbox`. The agent creates it if missing, with inter-container communication off (`com.docker.network.bridge.enable_icc=false`), so devices can't reach each other. The host, and therefore the agent's forwarder and readiness checks, still reaches them. Its Linux bridge is named `tb-docker`, which `deploy/host-isolation.sh` uses. Docker's predefined networks (e.g. `bridge`) are used as they are, without isolation.

Both images NAT the guest behind the container IP and forward every port except their own web (8006) and VNC (5900) ports. The agent core reaches `rdp` / `ssh` / `http(s)` at `<container IP>:<internal port>`. `vnc` (5900) reaches QEMU's display server in the container, so it works even before the guest has networking.

## Template params

| Param | Meaning |
|---|---|
| `docker_qemu.version` | dockur `VERSION` (e.g. `11`, `2025`, or an ISO URL) |
| `docker_qemu.edition`, `docker_qemu.language` | dockur `EDITION`, `LANGUAGE` |
| `docker_qemu.prepared_storage` | `local:<dir>` (relative to `prepared_dir`): a copy of a fully installed dockur `/storage` directory, copied per device to skip the 10–20 min install. **Limitation:** the account and password are the ones from when the snapshot was made; the generated password is not applied. |
| `docker_qemu.boot_image` | Linux/BSD: `https://` or `local:` disk image fetched through the agent's image cache (archives such as `.qcow2.xz` or `.tar.xz` are unpacked), copied per device and mounted as `/boot.<ext>`. The extension comes from the unpacked file's content: `.qcow2` (qcow2 magic), `.iso` (ISO 9660) or `.img` (raw, e.g. Kali's `disk.raw`). Defaults to the template image URL if that is not `docker://`. |
| `docker_qemu.boot_image_sha256` | optional checksum for the boot image |
| `cpu_mode` | `CPU_MODEL` (not for Windows): `host-passthrough` → `host`, `maximum` → `max`, `host-model` → `qemu64` on x86_64 (QEMU has no host-model outside libvirt; `host` on arm64), anything else is passed as a QEMU model name |
| `docker_qemu.boot` | qemux built-in OS name (e.g. `ubuntu`), used when there is no boot image. No provisioning happens in this case. |

Provisioning uses the shared `internal/cloudinit` seeds, written to `<dir>/seed.iso`:

- `cloud-init` (Linux, and FreeBSD/nuageinit for family `bsd`): NoCloud seed attached via `ARGUMENTS=-drive file=/seed.iso,format=raw,if=virtio,readonly=on`.
- `openbsd`: `tbseed` ISO attached as a CD-ROM (`tossbox-firstboot` looks at `cd0`/`cd1`) on its own virtio-scsi controller: `-device virtio-scsi-pci,id=tbseedscsi -drive file=/seed.iso,if=none,id=tbseed,format=raw,media=cdrom,readonly=on -device scsi-cd,bus=tbseedscsi.0,drive=tbseed`.

Families: `windows`, `linux`, `bsd`. **arm64 nodes:** templates name `docker://qemux/qemu-arm`; the same `/boot.<ext>`, `ARGUMENTS` and seed are used, VirGL (`GPU=Y`) is not offered (qemu-arm has none). The boot disk is grown with `qemu-img resize` when `qemu-img` is installed in the agent's environment; otherwise it keeps the cloud image's size.

## Backups, artifacts, images, resize

- **Backups** copy the device directory (container paused). It is self-contained: Linux boot disk + seed, or dockur's `/storage` with the disk image and the UEFI variables (`windows.vars`). dockur keeps its vTPM state in the container's tmpfs, so it is not persistent anyway and not part of backups.
- **Backup artifacts:** the directory is exported as is. A restore into a new device moves the directory into place and creates the container from the spec (no image download, no seed, no Windows installation); Linux boot disks are grown to `storage_gb` with `qemu-img`.
- **Image capture** (Linux only, needs `qemu-img`): the format of the boot disk is taken from its file name (`boot.qcow2` is qcow2, anything else raw), never probed: a guest could write a qcow2 header into a raw disk. qcow2 boot disks from images or artifacts that name a backing/data file are refused. The boot disk is copied (container paused), converted into a compact qcow2 and generalized with `virt-sysprep` when installed. Windows devices can't be captured (dockur installs Windows itself; use a prepared storage).
- **Resize** (stopped devices only, applied at the next stop when running): the container is recreated with the new `CPU_CORES`/`RAM_SIZE`/`DISK_SIZE` (dockur grows its data disk at the next start), Linux boot disks grow with `qemu-img resize`. Containers carry `tossbox.vcpus`, `tossbox.ram_mb`, `tossbox.cpu_cap`, `tossbox.storage_gb` labels with what they were created with.

## Sources (verified 2026-11-22)

- dockur/windows `readme.md` and `docs/environment.md`: `VERSION`, `EDITION`, `LANGUAGE`, `KEY`, `USERNAME`, `PASSWORD`, `HOST`, `RAM_SIZE`, `CPU_CORES`, `DISK_SIZE`, `COMMAND`, `HOST_PORTS`, `/dev/kvm`, `/dev/net/tun`, `NET_ADMIN`, `stop_grace_period: 2m`
- qemus/qemu `readme.md`, `docs/environment.md`, `src/install.sh`: `BOOT`, `/boot.{img,raw,iso,qcow2}` bind mounts, `ARGUMENTS`
