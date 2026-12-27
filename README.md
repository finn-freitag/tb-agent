# tb-agent

Node agent for [Tossbox](https://github.com/finn-freitag/tossbox), the self-hosted service for throwaway devices.

One agent runs per host (a homelab server, a spare PC, a Mac mini, a Pi with phones attached). It connects **outbound** to the dashboard, receives the desired state of its devices, and makes it happen through one or more **drivers**:

| Driver | Runs | Host | Status |
|---|---|---|---|
| `libvirt` | KVM VMs via the host's libvirt (Linux, Windows) | Linux | implemented, tested against real libvirt |
| `docker-qemu` | one container per VM (QEMU in Docker, e.g. dockur/windows) | Linux + Docker | tested (Linux + Windows guests) |
| `lxc` | Linux system containers via Incus | Linux + Incus | tested with Incus 6.0 |
| `incus-vm` | Linux VMs via Incus (type virtual-machine) | Linux + Incus | tested with Incus 6.0 |
| `android` | redroid / Cuttlefish / Android Emulator (Google Play images) | Linux (emulator: x86_64 + KVM, macOS) | redroid tested; Cuttlefish and emulator unit tested |
| `proxmox` | QEMU VMs on Proxmox VE via its REST API (Linux, Windows) | any (API client) | unit tested with a fake API, untested on real PVE |
| `hyperv` | Gen 2 Hyper-V VMs through PowerShell (Linux, Windows) | Windows | unit tested with a fake runner, untested on real Hyper-V |
| `microvm` | Linux microVMs on Firecracker or Cloud Hypervisor (fast throwaway shells) | Linux x86_64 + KVM, root | tested (see `docs/drivers/microvm.md`) |
| `orchard` | macOS VMs via Orchard/Tart (2 per Mac) | macOS | see `internal/driver/orchard` |
| `usb-phone` | physical phones over USB | Linux/macOS | see `internal/driver/usbphone` |

What the agent core does for every driver:
- **Enrollment and control stream:** a one-time token is exchanged for an mTLS client certificate. Then a long-lived gRPC stream ([tb-proto](https://github.com/finn-freitag/tb-proto)) carries Hello, Welcome, ApplyDevice/DeleteDevice, DeviceStatus and heartbeats.
- **Reconciler:** keeps the desired spec of every device, persisted in `data_dir/state.json`, so devices survive agent restarts and dashboard outages. Calls `Ensure`/`Destroy` and retries with backoff.
- **Readiness checks:** SSH banner, or a TCP connect for RDP/ADB, against the device's internal address.
- **Port forwarding:** a userspace TCP proxy from `listen_address:<public_port>` to the device's service. The dashboard gateway uses the same port number. Only sources in `allowed_sources` (default: the dashboard and private/Tailscale ranges) are forwarded, so the gateway's allowlists and rate limits can't be bypassed from the internet.
- **License pools:** Windows product keys from the node config are leased to devices, persisted in `data_dir/licenses.json`. Keys never leave the node.
- **Image cache:** `https://` images are downloaded once (resumable, sha256-verified) to `data_dir/images/cache`. `local:<file>` images are read from `data_dir/images/`.

## Install

First create the node in the dashboard (**Nodes → Add node**, with the address where the dashboard can reach this host, e.g. its Tailscale IP). Copy the enrollment token, then write a config based on [`examples/node.yaml`](examples/node.yaml).

The node must accept connections from the dashboard host on the device port range (default `40000-49999`), and must be able to reach the dashboard's gRPC port (default `7443`).

### Linux node with Docker (recommended)

```bash
mkdir tb-agent && cd tb-agent
curl -fsSLO https://raw.githubusercontent.com/finn-freitag/tb-agent/main/docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/finn-freitag/tb-agent/main/examples/node.yaml -o node.yaml
$EDITOR node.yaml
docker compose up -d
docker compose logs -f
```

The container uses host networking (forwarded ports open on the host) and talks to the host's libvirt through the mounted socket. VMs run in the host's libvirt, not in the container. For the other drivers, uncomment the matching socket or device mounts in `docker-compose.yml`.

### Linux node with systemd

```bash
sudo curl -fsSL -o /usr/local/bin/tb-agent https://github.com/finn-freitag/tb-agent/releases/latest/download/tb-agent-linux-amd64
sudo chmod +x /usr/local/bin/tb-agent
sudo mkdir -p /etc/tb-agent && sudo $EDITOR /etc/tb-agent/node.yaml
sudo curl -fsSL -o /etc/systemd/system/tb-agent.service https://raw.githubusercontent.com/finn-freitag/tb-agent/main/deploy/tb-agent.service
sudo systemctl daemon-reload && sudo systemctl enable --now tb-agent
```

### macOS node (Orchard)

Docker on macOS cannot reach Virtualization.framework, so the agent runs natively:

```bash
sudo curl -fsSL -o /usr/local/bin/tb-agent https://github.com/finn-freitag/tb-agent/releases/latest/download/tb-agent-darwin-arm64
sudo chmod +x /usr/local/bin/tb-agent
sudo mkdir -p /usr/local/etc/tb-agent /usr/local/var/lib/tb-agent /usr/local/var/log
sudo $EDITOR /usr/local/etc/tb-agent/node.yaml     # set data_dir: /usr/local/var/lib/tb-agent
sudo curl -fsSL -o /Library/LaunchDaemons/com.tossbox.agent.plist https://raw.githubusercontent.com/finn-freitag/tb-agent/main/deploy/com.tossbox.agent.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/com.tossbox.agent.plist
```

### Check a config

```bash
tb-agent check -config /etc/tb-agent/node.yaml
```

This prints the parsed config, whether the dashboard is reachable, and what each driver reports (capabilities, health).

## libvirt driver

Requirements on the host: libvirt with QEMU/KVM, a libvirt network (default `default`) and a storage pool (default `default`).

**Storage:** everything is created through the libvirt API in the configured storage pool. The agent needs no filesystem access to the pool, which keeps it container friendly:
- `tb-base-<hash>.img`: base image, uploaded once per template image and shared as the qcow2 backing file.
- `tb-<device>.qcow2`: the device's linked-clone overlay, sized to the requested storage.
- `tb-<device>-cidata.iso`: seed ISO: NoCloud for cloud-init (Linux, FreeBSD) or cloudbase-init (Windows), `tbseed` for OpenBSD.

**Domains** are named `tb-<device id>` and carry a `<tossbox:device>` metadata element. Only such domains are ever touched; other VMs on the host are left alone. Destroying a device removes the domain, its overlay, seed ISO, NVRAM and TPM state. Base images stay cached in the pool; delete unused `tb-base-*` volumes manually if needed.

**Guests:**
- **Linux** (`cloud-init`): hostname, the template's default user with the generated password and passwordless sudo, your SSH keys, password SSH login, qemu-guest-agent.
- **FreeBSD** (`cloud-init`, family `bsd`): the official `BASIC-CLOUDINIT` images read the NoCloud seed with nuageinit from the base system. The seed is FreeBSD flavoured: user with `/bin/sh` in `wheel`, `sudo` (NOPASSWD), `rsync` and `qemu-guest-agent` installed with `pkg`, sshd and the guest agent enabled with `sysrc`, `cloudinit.script` run with `/bin/sh`.
- **OpenBSD** (`openbsd`): image built with `packer/openbsd` from tb-templates. The seed is an ISO 9660 CD labeled `tbseed` with plain files (`instance_id`, `hostname`, `user`, `password`, optional `ssh_keys`, `packages`, `setup.sh`), applied by `tossbox-firstboot` in the image (format: tb-templates `docs/FORMAT.md`).
- **Windows** (`cloudbase-init`): the golden image (built with Packer from [tb-templates](https://github.com/finn-freitag/tb-templates)) must contain cloudbase-init, VirtIO drivers and OpenSSH. The seed sets the user and password, enables RDP with NLA and OpenSSH, and installs and activates the product key from the chosen license option. Windows VMs get UEFI with Secure Boot (libvirt firmware auto-selection, or explicit `windows.loader`/`nvram_template`) and a TPM 2.0 (swtpm), both configurable.

**CPU model:** `cpu_mode` (node config, default `host-passthrough`) or the template param `cpu_mode`: `host-passthrough`, `host-model`, `maximum`, or a QEMU CPU model name (e.g. `qemu64`, rendered as `<cpu mode='custom'>`). OpenBSD's kernel hangs with `host-passthrough` on some nested-KVM hosts.

**CPU cap:** `cpu_cap_percent` (share of the whole host) becomes a cgroup `global_quota` on the domain.

**Architectures:** the driver follows the host: x86_64 hosts get `q35` machines (BIOS, or UEFI for templates with `firmware: efi` and for Windows); arm64 (aarch64) hosts get the `virt` machine with AAVMF UEFI firmware (`/usr/share/AAVMF/AAVMF_CODE.fd` + `AAVMF_VARS.fd` when present, otherwise libvirt's firmware auto-selection; Secure Boot off), a host GIC, `host-passthrough` CPU, virtio-gpu instead of VGA/QXL, USB tablet and keyboard on qemu-xhci, SCSI instead of SATA (seed CD-ROM on virtio-scsi), a serial console and no x86 features (APIC, Hyper-V, PIT/RTC timers, SMM). Windows is refused on arm64. Capabilities report `arch` as `x86_64` or `arm64`; the dashboard sends the image for that arch, the agent picks nothing arch specific itself.

**Firmware state:** UEFI variable stores (`/var/lib/libvirt/qemu/nvram`) and TPM state (`swtpm_dir`, default `/var/lib/libvirt/swtpm/<uuid>/tpm2`, owned by `swtpm_user`, default `tss`) are not in a storage pool, so backups read and write them directly. When the agent runs in a container, mount both directories (opt-in, commented out in `docker-compose.yml`: the mounts expose TPM key material read-write and make Docker create missing host directories).

**VNC:** each VM has a VNC console served by QEMU on the host (`vnc_listen`, default `127.0.0.1`, autoport). Its password is the device password truncated to 8 characters, which is a VNC protocol limitation. The driver implements the optional `ServiceEndpoint` extension, so the agent forwards the `vnc` service to that console rather than to the guest.

**Networking:** the VM's IP comes from the libvirt network's DHCP leases, or the guest agent when using `bridge`. The agent forwards public ports to `<vm ip>:<internal port>`. Each VM's bridge port is isolated (`<port isolated='yes'/>`, `isolate_ports: true` by default), so VMs on the same network can't reach each other.

**Public addresses:** with `public_addresses.enabled`, VMs can get real, routed IPv4/IPv6 addresses (e.g. from your own AS) on a second NIC, with a firewall per device that is edited in the dashboard. See [docs/public-addresses.md](docs/public-addresses.md).

## File transfer

Linux devices provisioned with cloud-init get `rsync` and an SFTP subsystem (`internal-sftp` if the image configures none), so `scp -r`, `sftp` and `rsync -e ssh` work for uploading projects and downloading results. Windows devices (OpenSSH) support `scp` and `sftp`, not rsync. Tested through the public gateway, upload and download with identical checksums.

## Device isolation

Devices of different users share a node, so the agent keeps them apart:

- **Device to device:** the Docker network `tossbox` has inter-container communication off, libvirt VMs get isolated bridge ports, and Incus NICs use `security.port_isolation`.
- **Device to node and LAN:** [`deploy/host-isolation.sh`](deploy/host-isolation.sh) adds firewall rules (run once as root, `install` also sets up a systemd unit). Devices then only reach the internet, plus DHCP/DNS on the node. Otherwise a device could reach every service on the node's LAN, e.g. a router or Home Assistant.
- **Inbound:** forwarded device ports only accept the dashboard and private networks (`allowed_sources`).
- **adb:** redroid devices require adb authentication with the owner's keys (see `docs/drivers/android.md`).

- **Network policy per device:** `internet` (default; with `deploy/host-isolation.sh` private networks are blocked) or `offline`. Offline devices sit on separate networks without any forwarding: the Docker network `tossbox-offline` (internal), the libvirt network `tossbox-offline` (no `<forward>`, no DNS) and the Incus bridge `tb-incus-off` (no NAT). They have no internet and no DNS, but users still reach them through their forwarded services and Guacamole, because those connections start on the node. Supported by docker-qemu, android (redroid; emulator as root on Linux via a network namespace), browser, libvirt (network mode) and lxc.
  - lxc containers provision online first: they boot on the normal network until cloud-init has finished (the `images:` cloud variants install the SSH server on first boot), then the agent moves them to `tb-incus-off` and restarts them (`offline_provision_timeout`, default 15m).
  - VMs and the other containers are offline from the first boot: templates that install packages on first boot (`cloudinit.packages`, desktop templates) can't finish there.

## GPU sharing

Devices can ask for a GPU (`gpu: true` in the API, "Share the node's GPU" in the UI). How they get one depends on the driver:

| Driver | Mode | How |
|---|---|---|
| libvirt | `virgl` | `drivers.libvirt.gpu: virgl`: shared paravirtual 3D (virtio-gpu with VirGL on the node's render node), unlimited devices. Needs the EGL libraries on the host (`sudo sh deploy/host-gpu.sh virgl`) and a guest kernel with virtio-gpu (Debian generic, Ubuntu, Fedora; not Debian `genericcloud`). Tested: OpenGL 4.3 "virgl (Intel UHD 730)" in a Debian guest. ChromeOS shows a garbled VNC picture with VirGL, so its templates don't use it by default |
| libvirt | `sriov` | `drivers.libvirt.gpu: sriov` + `gpu.sriov.pf`: each device gets its own SR-IOV virtual function (PCI passthrough, bound to vfio-pci by libvirt), so as many devices as VFs. Intel iGPUs need the xe driver in SR-IOV mode: `sudo sh deploy/host-gpu.sh sriov 7` (reboot; `revert` undoes it). Tested on a UHD 730 (12th gen, kernel 7.0): 7 VFs; in an Ubuntu 26.04 guest the VF runs in "SR-IOV VF mode" with hardware H.264 decode and encode (VA-API, iHD). Linux guests get `xe force_probe` for the VF's device ID via cloud-init automatically; Windows guests need Intel's current graphics driver. The VM screen (VNC/Guacamole) still comes from the emulated display |
| docker-qemu | `sriov` | default when the node has VFs (`drivers.docker-qemu.gpu: auto`): the VF is passed through with VFIO (`/dev/vfio/<group>`, `IPC_LOCK`, unlimited memlock, `-device vfio-pci`). Works for Windows (dockur, no golden image needed) and Linux guests. `host-gpu.sh sriov` binds the VFs to vfio-pci. libvirt and docker-qemu share one pool of VFs |
| docker-qemu | `render` | without VFs: qemux renders the guest's virtio-gpu with VirGL (`GPU=Y`, `/dev/dri`); Linux guests only |
| android (redroid) | `render` | the device renders on the host GPU (`androidboot.redroid_gpu_mode=host`) |
| lxc | `render` | an Incus `gpu` device (the container sees the host's render node) |

Drivers report which guest families can use their GPU, and the agent reports its `local:` images (Packer golden images). The dashboard only places a device where both fit. For example, a Windows device with a GPU goes to docker-qemu when libvirt has no Windows golden image. The agent container needs `/dev/dri` (see `docker-compose.yml`) to find the render node. Templates can mark a GPU as `required` or `recommended` (param `gpu`). Admins can limit devices with a GPU per user (quota `max_gpus`).

## Disposable browsers

The `browser` driver runs web browsers in containers (templates `browser-firefox`, `browser-chromium`, based on jlesage images): VNC on 5900 (password = device password, used by Guacamole) and a web UI on 5800 behind a login page (device user + password). Nothing persists: deleting the device deletes the profile, history and downloads. Containers run with `no-new-privileges`, a PID limit and a memory limit. The container disk isn't limited by `storage_gb`.

## Backups

The dashboard lists the backups each device should have (`DeviceSpec.backups`); the agent creates missing ones one at a time, deletes ones that are no longer listed, and resets a device to a backup when `DeviceSpec.restore` changes. Backups live in `<data_dir>/backups/<device>/<backup>/` and are deleted with the device, so make sure the node has room for them (their size counts towards the node's measured storage use).

| Driver | Backup | While the device runs |
|---|---|---|
| libvirt | copy of the VM's overlay disk (only what changed against the base image), downloaded through the libvirt API, plus the UEFI variable store, the TPM state and firmware/machine/device-model metadata (`meta.json`), so Secure Boot and BitLocker guests survive a restore | VM paused (QEMU flushes its writes first) |
| docker-qemu | copy of the device directory (disk image, dockur storage) | container paused |
| android (redroid) | copy of the device's `/data` directory | container paused |
| lxc, incus-vm | Incus snapshot `tb-backup-<id>` in the instance's storage pool | instance frozen |
| android (emulator) | copy of the AVD directory (node-local) | emulator process paused |
| microvm | copy of the raw disk (+ seed, `meta.json`); also exportable as artifact, image capture, offline resize (see `docs/drivers/microvm.md`) | VM paused through the VMM API |

Copies keep sparse files sparse and are reflinked on btrfs/xfs. A restore powers the device off, puts the backup in place and starts the device again (if its power is on); if the password was reset after the backup, the current password is applied again. The browser, orchard and usb-phone drivers don't support backups.

## Artifacts: export, restore anywhere, images, resize (protocol v0.9)

Artifacts are blobs the dashboard keeps off the node. The agent moves them with the `Artifacts` gRPC service on a second mTLS connection with the node certificate, plus a short-lived token per transfer from the spec (never logged, never reported; the spec is persisted with mode 0600, rejected tokens are remembered as hashes only). Uploads are 1 MiB chunks with a sha256 trailer; downloads resume after interruptions and agent restarts (`<data_dir>/transfers/`), are checked against free space (keeping 2 GiB free) and verified before anything is used. Transient errors are retried with backoff (5 s to 5 min, 8 attempts); a rejected token (UNAUTHENTICATED) puts the transfer on hold and lists the artifact in `token_rejected_artifacts` until the dashboard sends a new token. Payloads are zstd compressed; multi-file payloads are tars of `manifest.json` + `data/` that are extracted under strict rules (only files and directories, clean names, manifest match, limits, `os.Root` confinement, zero blocks become holes).

| | libvirt | docker-qemu | lxc, incus-vm | android, browser, orchard, usb-phone |
|---|---|---|---|---|
| `backup_artifacts` (export, restore from artifact, also into new devices) | yes: disk flattened onto its base image inside the storage pool, NVRAM, TPM state, metadata | yes: the device directory | yes: Incus instance backup of the snapshot | no (redroid's `/data` needs uids/symlinks the artifact format can't carry) |
| `image_capture` | yes: flattened qcow2, generalized with `virt-sysprep` when installed | Linux: boot disk as qcow2 (needs `qemu-img`), `virt-sysprep` when installed; not Windows | yes: Incus image (unified tarball, format `tar`); not generalized | no |
| `resize` | CPU/RAM offline; live with `live_resize: true`; disk offline and live | CPU/RAM/disk offline (container recreated) | CPU/RAM/disk live | none |

**proxmox** offers local backups (vzdump), CPU/RAM offline and disk live resize, but no backup artifacts or image capture (the PVE API can't download or upload archives and disks). **hyperv** offers all three: backups and image captures are standalone VHDX files (UEFI variables and vTPM state are not part of them), CPU/RAM offline, disk live. See `docs/drivers/proxmox.md` and `docs/drivers/hyperv.md`.

**Untrusted artifacts.** Backups and images from artifacts come from other nodes (or from whoever could upload them), so the agent treats their content as hostile: qcow2 disks and images that name a backing file or an external data file are refused (`internal/qimg` parses the header and, when installed, cross-checks `qemu-img info -f qcow2 --output=json`); every `qemu-img` call names its formats explicitly, and guest disks are always read as `raw` (a guest can write a qcow2 header into its raw disk); libvirt domains carry an explicit `<backingStore/>` (or the one known base image); Incus backup tarballs are rewritten before import so that only the guest's identity survives (see `docs/drivers/lxc.md`); zstd windows are limited to 64 MiB; decompressing an image without announced size is bounded by the free disk space; the image cache is used only if its recorded sha256 matches the spec; restore staging is per device; stale partial downloads (older than 72 h) are removed at startup. Hostnames are validated before a driver provisions a device.

**Long transfers and power changes.** An export, capture or restore runs inside the device's reconcile loop: while one is running (minutes for big disks), a power change or other spec change of that device waits until it is done or the transfer is cancelled by removing it from the spec. Other devices are not affected.

**Restore into a device that doesn't exist yet** (after deletion, or moving devices between nodes): the agent downloads and checks the artifact (kind, driver, backend, arch, `min_storage_gb`, space) before touching anything, then the driver creates the device from it without template image or guest provisioning, applies resources (disk grown to `storage_gb`), network policy, GPU, services and power from the spec. On failure the partial device is removed and the device stays FAILED with `restore_error`; it never falls back to a fresh template install. The backup's password counts only when the artifact comes from the same device id; otherwise the spec password is applied once the device is ready (drivers with password reset).

**Image captures** copy the device (or a local backup) without modifying it, generalize the copy offline if asked (`virt-sysprep`: machine-id, SSH host keys, cloud-init state, DHCP leases, logs, histories, the default user's password; Windows can't be sysprepped offline, the status message says so), convert and upload it. Templates can then use `artifact:<id>` image URLs: the image cache downloads them once (keyed by artifact id), verifies, decompresses and extracts them.

**Resize:** the agent compares the spec's resources with what the device has (`applied_resources`), applies what the driver can apply in the current power state and keeps the rest pending (`resources_pending`) until the device is stopped; it never restarts a device for that. Storage only grows (the guest grows its partition, e.g. cloud-init `growpart` at boot); a smaller value is reported in `resize_error`.

## Development

```bash
nix-shell                     # Go toolchain
go build ./... && go vet ./... && go test -race ./...

# Real libvirt test: creates and destroys a Debian 13 VM (768 MB) on qemu:///system
TB_IT_DATA_DIR=/tmp/tb-it go test -tags integration -run TestLibvirtDebian -v -timeout 30m ./internal/agent

# Real artifact round trip (as root: nvram/swtpm dirs): backup -> export to an
# in-process Artifacts server -> restore into a new device (UEFI + Secure Boot +
# TPM, CirrOS), resize, capture, boot from the image artifact
go test -c -tags integration -o /tmp/agent.test ./internal/agent
sudo TB_IT_DATA_DIR=/var/tmp/tb-it /tmp/agent.test -test.run TestLibvirtArtifacts -test.v -test.timeout 30m

# virt-sysprep generalization of a real image
TB_IT_SYSPREP_IMAGE=/path/debian-13-genericcloud-amd64.qcow2 go test -tags integration ./internal/driver/sysprep
```

Layout:

```
cmd/tb-agent          entrypoint: run | check | version
internal/agent        enrollment, control stream, reconciler, port forwarding, readiness
internal/config       node.yaml parsing and validation
internal/driver       driver interface + registry; one package per driver
internal/images       image download cache (https, local:, artifact:)
internal/artifact     artifact tar format, safe extraction, Artifacts transfer client
internal/licenses     Windows license key leasing
internal/cloudinit    seed ISOs (cloud-init incl. FreeBSD nuageinit / cloudbase-init / openbsd tbseed)
internal/hostinfo     host CPU/RAM/storage
deploy/               systemd unit, launchd plist
```

Each driver registers itself in `init()` (`driver.Register`). Which drivers are active is decided by the `drivers:` section of the node config.

Optional driver interfaces (see `internal/driver/driver.go`), detected by type assertion and reported as capabilities: `PasswordSetter`, `Backuper`, `ArtifactBackuper` (export a backup's `data/` tree, import it into an existing or new device), `ImageCapturer` (copy, generalize, convert into `qcow2`/`raw`/`vhdx`/`tar`), `Resizer` (applied resources, apply CPU/RAM/disk changes offline or live) and `EndpointResolver`. The core does all transfers, packing, checks and state; drivers only produce and consume local files.
