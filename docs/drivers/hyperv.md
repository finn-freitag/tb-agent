# hyperv driver

Generation 2 Hyper-V VMs (Linux, Windows) on the Windows host the agent runs on. Windows 10/11 Pro or Windows Server with the Hyper-V role; the agent (as a service, see `tb-agent service install`) must run with administrator rights.

Status: **untested on a real Hyper-V host.** The driver is written against the Hyper-V cmdlet documentation (<https://learn.microsoft.com/powershell/module/hyper-v/>) and unit tested with a fake PowerShell runner that checks the scripts' arguments (`internal/driver/hyperv`). Expect to fix small cmdlet details on first contact, especially the extended port ACLs and checkpoint based backups.

## Requirements

- Hyper-V role/feature enabled, agent running elevated.
- [`qemu-img`](https://www.qemu.org/download/#windows) in `PATH` (or `qemu_img:`) to convert qcow2/raw images; VHDX images work without it.
- A virtual switch: the built-in `Default Switch` (NAT + DHCP, client Windows only) or your own (see `nat_subnet`).

## Config

```yaml
drivers:
  hyperv:
    # path: D:\tossbox\hyperv      # base images + VM directories (default: <data_dir>\hyperv); fast local NTFS
    switch: Default Switch          # virtual switch VMs connect to
    # nat_subnet: 192.168.252.0/24  # create an internal switch with this name + NetNat if it doesn't exist
    # allow_private: [192.168.1.53/32]   # extra private destinations "internet" devices may reach
    # allow_ipv6: false             # true: "internet" devices may use global IPv6 (default: all guest IPv6 denied)
    # deny_nets: [2001:db8:1::/48]  # extra CIDRs "internet" devices must not reach (your LAN's global v6 prefix!)
    # qemu_img: C:\Program Files\qemu\qemu-img.exe
    # stop_timeout: 90s             # graceful shutdown before power off
    # families: [linux, windows]
    # windows: {secure_boot: true, tpm: true, linux_secure_boot: true}
```

`nat_subnet` creates the internal switch `switch` with the host at the first address and a `NetNat`. Windows has no DHCP server for it: you must provide one (the `Default Switch` has one built in).

## Mapping

- **VM:** `tb-<device>`; the VM notes carry `tossbox:{"device":...,"ready":true,"cpu_cap":N}`. Only VMs with that marker are listed, changed or deleted; a VM that merely has a `tb-` name is refused. A VM without `ready` is a half-created leftover and gets recreated.
- **Disk:** the template image is converted once with `qemu-img convert -O vhdx -o subformat=dynamic` into `<path>\bases\tb-base-<hash>.vhdx` (read-only); each device gets a differencing VHDX on it (`New-VHD -Differencing`), grown to `storage_gb` (`Resize-VHD`). The cache key is image URL plus sha256, and the agent's own image cache is keyed by URL: a moving URL such as `.../latest/...` stays pinned to its first download (as with the libvirt driver); pin a new `sha256` or delete `bases\\tb-base-*.vhdx` and the agent's image cache entry to refresh. VHDX images (`local:*.vhdx`, `artifact:` images captured by this driver) are used as they are.
- **Firmware:** Gen 2 with Secure Boot: template `MicrosoftWindows` for Windows, `MicrosoftUEFICertificateAuthority` for Linux (distributions whose boot loader isn't Microsoft-signed need template param `hyperv.secure_boot: off`). Windows VMs get a vTPM (`Set-VMKeyProtector -NewLocalKeyProtector`, `Enable-VMTPM`). Template params `secure_boot` and `tpm` (`true`/`false`, same as for the proxmox driver) and `hyperv.secure_boot` / `hyperv.tpm` (also as device params) override the node config.
- **Resources:** static memory = `ram_mb`, `vcpus`, the CPU cap becomes `Set-VMProcessor -Maximum` (percent of the VM's own processors, converted from the node share).
- **Provisioning:** the NoCloud seed (`internal/cloudinit`, cloud-init for Linux, cloudbase-init for Windows golden images) is attached as a DVD drive. `windows-unattend` is not supported: use a golden image with cloudbase-init (see `packer/windows` in tb-templates; convert the qcow2 or build a VHDX).
- **Network policy:** extended port ACLs (`Add-VMNetworkAdapterExtendedAcl`) on the VM's NIC. Inbound is allowed (stateful, so the agent's forwarded connections work; anything that can reach the switch can reach the guest, so keep untrusted hosts off it). Outbound DHCP is limited to the client port (68 to 67) and the destinations `255.255.255.255` and, with `nat_subnet`, the managed gateway; unicast renewals to other servers fall back to rebind/discover. `offline` denies every other outbound packet, IPv4 and IPv6. `internet` blocks private ranges (RFC 1918, 169.254/16, 100.64/10, fc00::/7, fe80::/10 and `deny_nets`) except DNS and `allow_private`. **IPv6:** the agent cannot know which global prefixes are your LAN, so `internet` guests get no IPv6 unless `allow_ipv6: true`; if you enable it, list your LAN's global prefixes in `deny_nets`. Guests on the same switch can't reach each other with `internet`.
- **Internal IP:** `Get-VMNetworkAdapter` addresses (needs the Hyper-V integration services; Linux guests need `hv_kvp_daemon`; the cloud-init seed installs `hyperv-daemons` (Debian, Fedora/RHEL family), `linux-cloud-tools-virtual` (Ubuntu), `hyperv` (Arch) or `hyper-v` (openSUSE) on first boot, which needs network access, and distributions without such a package rely on the fallback). Fallback: the host's neighbor cache (`Get-NetNeighbor`) by the VM's MAC address, which works without guest support once the guest has talked to the host.
- **Power:** graceful stop through the shutdown integration service, power off after `stop_timeout` or if it fails.
- **Resize:** vCPUs, RAM and CPU cap while stopped; the disk grows live (SCSI VHDX) or stopped.
- **Backups:** a standalone dynamic VHDX (`Convert-VHD`, merges the differencing chain). Running VMs get a temporary checkpoint `tb-backup-<random>`, so the VM keeps running and the frozen parent disk is the point-in-time state; it is removed afterwards (checkpoints of crashed runs older than 12 hours are merged away at the next backup). Restore copies the backup next to the disk first (free space checked, size verified), then swaps the disks and deletes the old one last; a failed copy keeps the existing disk.
- **Backup artifacts:** the backup directory (`disk.vhdx`, `meta.json`) is self-contained and exported as it is; imports create the VM around the VHDX (no template image, no seed). The UEFI variable store and vTPM state stay in Hyper-V's VM configuration and are not exported: BitLocker protected Windows disks need their recovery key on another host.
- **Image capture:** a standalone VHDX (artifact format `vhdx`). Not generalized (no offline sysprep on a Windows host): sysprep Windows guests in the guest before capturing.
- **Not offered:** password reset (PowerShell Direct needs the old password, Linux guests have no host channel), GPU, VNC (use RDP/SSH).
- **Security:** all PowerShell scripts are constants; every value (names, paths, notes, rules) is passed as base64 JSON in the `TB_ARGS` environment variable and read as `$A`. Device ids are restricted to `[A-Za-z0-9-]`.

## Windows service

`tb-agent service install` runs the agent as a Windows service (LocalSystem has the needed rights). Defaults for `data_dir` and the config are below `%ProgramData%\tb-agent`. `%ProgramData%` is readable by every local user, so the agent (at `service install`, at every start, also for interactive `tb-agent run`) replaces the ACL of `data_dir` and the config file with a protected DACL granting full control to SYSTEM and Administrators only (client key, `devices.json` with device passwords, `licenses.json`, node config). The same is applied to the driver's `path` (seed ISOs contain passwords); Hyper-V adds the per-VM ACEs it needs to the VHDX and ISO files it attaches. If you put `data_dir` or `path` on another volume, the agent still restricts them; do not grant Users access afterwards.
