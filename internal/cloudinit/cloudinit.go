// Package cloudinit builds the provisioning seed ISOs of the guest profiles:
// NoCloud "cidata" for cloud-init (Linux, FreeBSD's nuageinit) and
// cloudbase-init (Windows), and the "tbseed" ISO of the openbsd profile.
package cloudinit

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/kdomanski/iso9660"
	"gopkg.in/yaml.v3"
)

// Params are the per-device provisioning inputs.
type Params struct {
	InstanceID string // device id
	// Family is the template family; "bsd" selects the FreeBSD (nuageinit)
	// variant of the cloud-init profile. Empty means linux.
	Family     string
	Hostname   string
	User       string // default user (template default_user)
	Password   string
	SSHKeys    []string
	ProductKey string // Windows only, may be empty
	// Packages are extra packages for Linux guests (best effort).
	Packages []string
	// NoGuestAgent skips qemu-guest-agent (containers have no virtio port;
	// enabling it there only blocks cloud-init until systemd times out).
	NoGuestAgent bool
	// HyperVGuest installs the Hyper-V integration daemons (KVP, VSS) on
	// Linux guests where the distribution packages them, so the host can
	// read the guest's IP address (best effort, needs network at first boot).
	HyperVGuest bool
	// Script is an optional shell script run as root once, after packages are
	// installed (template param cloudinit.script). Output goes to
	// /var/log/tossbox-setup.log.
	Script string
	// GPUForceProbe is the PCI device ID (e.g. "4692") of a passed-through
	// Intel GPU VF that the guest's xe driver only binds with force_probe
	// (platforms not officially supported by xe). Empty = nothing to do.
	GPUForceProbe string
	// NetworkUpdates lets cloud-init apply the seed's network-config on every
	// boot instead of only the first one, so that it can be changed later.
	NetworkUpdates bool
}

// TemplateExtras reads the generic cloud-init template params:
// cloudinit.packages (space or comma separated) and cloudinit.script.
func TemplateExtras(params map[string]string) (packages []string, script string) {
	return strings.Fields(strings.ReplaceAll(params["cloudinit.packages"], ",", " ")), params["cloudinit.script"]
}

// WithTemplate returns p with the template's generic cloud-init extras added.
func (p Params) WithTemplate(params map[string]string) Params {
	pkgs, script := TemplateExtras(params)
	p.Packages = append(append([]string(nil), p.Packages...), pkgs...)
	if script != "" {
		p.Script = script
	}
	return p
}

// Seed holds the files of a seed ISO: the NoCloud meta-data and user-data,
// or (Files set) arbitrary files under another volume label.
type Seed struct {
	MetaData []byte
	UserData []byte
	// Label is the ISO volume label ("" = "cidata").
	Label string
	// Files replace meta-data/user-data when set (openbsd profile).
	Files []File
	// NetworkConfig is an optional cloud-init network-config (version 2),
	// for hosts without DHCP (microvm: static addresses).
	NetworkConfig []byte
}

// FileMap returns the NoCloud seed's files by name.
func (s Seed) FileMap() map[string][]byte {
	f := map[string][]byte{"meta-data": s.MetaData, "user-data": s.UserData}
	if len(s.NetworkConfig) > 0 {
		f["network-config"] = s.NetworkConfig
	}
	return f
}

// File is one file in the root directory of a seed ISO.
type File struct {
	Name    string
	Content []byte
}

// ForProfile builds the seed for a guest profile ("cloud-init",
// "cloudbase-init" or "openbsd"). For "cloud-init", p.Family "bsd" selects
// the FreeBSD variant.
func ForProfile(profile string, p Params) (Seed, error) {
	if p.User == "" {
		p.User = "tossbox"
	}
	switch profile {
	case "cloud-init", "":
		if p.Family == "bsd" {
			return FreeBSD(p)
		}
		return Linux(p)
	case "cloudbase-init":
		return Windows(p), nil
	case "openbsd":
		return OpenBSD(p)
	default:
		return Seed{}, fmt.Errorf("cloudinit: unsupported guest profile %q", profile)
	}
}

func metaData(p Params) []byte {
	b, _ := yaml.Marshal(map[string]string{"instance-id": p.InstanceID, "local-hostname": p.Hostname})
	return b
}

// sshdSetup enables password logins and, if none is configured, the
// built-in SFTP server, then (re)starts sshd (systemd or OpenRC).
const sshdSetup = `rm -f /etc/ssh/sshd_config.d/*-cloudimg-settings.conf; mkdir -p /etc/ssh/sshd_config.d
printf 'PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/00-tossbox.conf
grep -qs '^Include.*sshd_config.d' /etc/ssh/sshd_config || sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
if ! sshd -T 2>/dev/null | grep -qi '^subsystem sftp'; then printf 'Subsystem sftp internal-sftp\n' >> /etc/ssh/sshd_config.d/00-tossbox.conf; fi
for s in ssh sshd; do systemctl enable $s 2>/dev/null; systemctl restart $s 2>/dev/null; rc-update add $s 2>/dev/null; rc-service $s restart 2>/dev/null; done; true`

// hypervDaemonsSetup installs hyperv-daemons (Debian, Fedora/RHEL family,
// Arch: hyperv, openSUSE: hyper-v) or linux-cloud-tools (Ubuntu) and starts
// the KVP daemon, which reports the guest's IP addresses to Hyper-V. Not a
// failure if the distribution has no such package (Alpine, NixOS, ...).
const hypervDaemonsSetup = `. /etc/os-release 2>/dev/null
case " $ID $ID_LIKE " in
*" ubuntu "*) apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y linux-cloud-tools-virtual "linux-cloud-tools-$(uname -r)" ;;
*" debian "*) apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y hyperv-daemons ;;
*" fedora "*|*" rhel "*|*" centos "*) dnf install -y hyperv-daemons ;;
*" suse "*|*" opensuse "*) zypper -n install hyper-v ;;
*" arch "*) pacman -Sy --noconfirm hyperv ;;
esac >/var/log/tossbox-hyperv-daemons.log 2>&1
for u in hv-kvp-daemon hv_kvp_daemon hv-vss-daemon hv_vss_daemon; do systemctl enable --now --no-block $u 2>/dev/null; done; true`

// Linux builds a cloud-init seed: hostname, default user with password and
// sudo, SSH keys, password SSH login and the QEMU guest agent.
func Linux(p Params) (Seed, error) {
	user := map[string]any{
		"name":        p.User,
		"sudo":        "ALL=(ALL) NOPASSWD:ALL",
		"shell":       "/bin/bash",
		"lock_passwd": false,
	}
	if len(p.SSHKeys) > 0 {
		user["ssh_authorized_keys"] = p.SSHKeys
	}
	var pkgs []string
	runcmd := []any{
		// Some images ship sshd drop-ins that disable password logins.
		// Some images ship sshd drop-ins that disable password logins, and some
		// (e.g. Incus cloud images) an sshd_config without an SFTP subsystem,
		// which scp (SFTP protocol) and sftp need for file transfers.
		[]string{"sh", "-c", sshdSetup},
	}
	if !p.NoGuestAgent {
		pkgs = append(pkgs, "qemu-guest-agent")
		runcmd = append(runcmd, []string{"sh", "-c", "systemctl enable --now --no-block qemu-guest-agent 2>/dev/null || true"})
	}
	if p.HyperVGuest {
		runcmd = append(runcmd, []string{"sh", "-c", hypervDaemonsSetup})
	}
	// rsync: file transfers / project uploads over SSH (same package name
	// on all common distributions).
	pkgs = append(pkgs, "rsync")
	pkgs = append(pkgs, p.Packages...)
	var files []any
	if id := p.GPUForceProbe; id != "" {
		files = append(files, map[string]any{"path": "/etc/modprobe.d/tossbox-gpu.conf", "permissions": "0644",
			"content": "# Tossbox: SR-IOV GPU VF (xe driver, force probe)\noptions xe force_probe=" + id + "\noptions i915 force_probe=!" + id + "\n"})
		// The driver already gave up during this boot: bind it now. The
		// modprobe.d options apply on later boots (initramfs is updated too).
		runcmd = append(runcmd, []string{"sh", "-c", "modprobe -r xe 2>/dev/null; modprobe xe; command -v update-initramfs >/dev/null && update-initramfs -u >/dev/null 2>&1; true"})
	}
	if p.Script != "" {
		files = append(files, map[string]any{"path": "/var/lib/tossbox/setup.sh", "permissions": "0755", "content": p.Script})
		runcmd = append(runcmd, []string{"sh", "-c", "bash /var/lib/tossbox/setup.sh > /var/log/tossbox-setup.log 2>&1"})
	}
	cfg := map[string]any{
		"hostname":         p.Hostname,
		"manage_etc_hosts": true,
		"users":            []any{"default", user},
		"chpasswd": map[string]any{
			"expire": false,
			"users":  []any{map[string]any{"name": p.User, "password": p.Password, "type": "text"}},
		},
		"ssh_pwauth": true,
		"packages":   pkgs,
		"runcmd":     runcmd,
	}
	if len(files) > 0 {
		cfg["write_files"] = files
	}
	if p.NetworkUpdates {
		cfg["updates"] = map[string]any{"network": map[string]any{"when": []string{"boot-new-instance", "boot"}}}
	}
	body, err := yaml.Marshal(cfg)
	if err != nil {
		return Seed{}, err
	}
	return Seed{MetaData: metaData(p), UserData: append([]byte("#cloud-config\n"), body...)}, nil
}

// FreeBSD builds a cloud-init seed for FreeBSD's nuageinit (base system,
// 14.1+), which reads a subset of cloud-config: no systemd, bash or sudo in
// the base system, so the user gets /bin/sh, sudo and rsync are installed
// with pkg, and services are enabled with sysrc. runcmd entries are plain
// strings (nuageinit runs them with /bin/sh). nuageinit doesn't create
// directories for write_files, so the script goes to /root.
func FreeBSD(p Params) (Seed, error) {
	user := map[string]any{
		"name":        p.User,
		"sudo":        "ALL=(ALL) NOPASSWD:ALL",
		"shell":       "/bin/sh",
		"groups":      "wheel",
		"lock_passwd": false,
	}
	if len(p.SSHKeys) > 0 {
		user["ssh_authorized_keys"] = p.SSHKeys
	}
	pkgs := []string{"sudo", "rsync"}
	runcmd := []any{"sysrc sshd_enable=YES; service sshd restart"}
	if !p.NoGuestAgent {
		pkgs = append(pkgs, "qemu-guest-agent")
		runcmd = append(runcmd, "sysrc qemu_guest_agent_enable=YES; service qemu-guest-agent start")
	}
	pkgs = append(pkgs, p.Packages...)
	cfg := map[string]any{
		"hostname": p.Hostname,
		"users":    []any{user},
		"chpasswd": map[string]any{
			"expire": false,
			"users":  []any{map[string]any{"name": p.User, "password": p.Password, "type": "text"}},
		},
		"ssh_pwauth": true,
		"packages":   pkgs,
	}
	if p.Script != "" {
		cfg["write_files"] = []any{map[string]any{"path": "/root/tossbox-setup.sh", "permissions": "0755", "content": p.Script}}
		runcmd = append(runcmd, "/bin/sh /root/tossbox-setup.sh > /var/log/tossbox-setup.log 2>&1")
	}
	cfg["runcmd"] = runcmd
	body, err := yaml.Marshal(cfg)
	if err != nil {
		return Seed{}, err
	}
	return Seed{MetaData: metaData(p), UserData: append([]byte("#cloud-config\n"), body...)}, nil
}

// OpenBSDLabel is the volume label of the openbsd profile's seed ISO.
const OpenBSDLabel = "tbseed"

var openbsdUser = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,30}$`)

var hostLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// ValidHostname checks a hostname (RFC 1123: dot separated labels of letters,
// digits and hyphens). The seed builders quote their values anyway; the agent
// calls this before it asks a driver to provision a device, as defense in
// depth (the dashboard validates hostnames too, the agent doesn't rely on
// that). Empty is allowed (the guest keeps its own).
func ValidHostname(h string) error {
	if h == "" {
		return nil
	}
	if len(h) > 253 {
		return fmt.Errorf("cloudinit: hostname too long")
	}
	for _, l := range strings.Split(h, ".") {
		if !hostLabel.MatchString(l) {
			return fmt.Errorf("cloudinit: invalid hostname %q", h)
		}
	}
	return nil
}

// oneLine rejects values that would spill into further lines of a seed file.
func oneLine(field, v string) error {
	if strings.ContainsAny(v, "\r\n\x00") {
		return fmt.Errorf("cloudinit: %s must be a single line", field)
	}
	return nil
}

// OpenBSD builds the seed of the openbsd guest profile: plain files read by
// tossbox-firstboot in the image (tb-templates packer/openbsd, format in
// tb-templates docs/FORMAT.md). Only setup.sh is ever executed.
func OpenBSD(p Params) (Seed, error) {
	if !openbsdUser.MatchString(p.User) {
		return Seed{}, fmt.Errorf("cloudinit: invalid user name %q for OpenBSD", p.User)
	}
	if p.Password == "" {
		return Seed{}, errors.New("cloudinit: OpenBSD seed without a password")
	}
	for f, v := range map[string]string{"instance id": p.InstanceID, "hostname": p.Hostname, "password": p.Password} {
		if err := oneLine(f, v); err != nil {
			return Seed{}, err
		}
	}
	line := func(v string) []byte { return []byte(v + "\n") }
	files := []File{
		{"instance_id", line(p.InstanceID)},
		{"hostname", line(p.Hostname)},
		{"user", line(p.User)},
		{"password", line(p.Password)},
	}
	if len(p.SSHKeys) > 0 {
		var b strings.Builder
		for _, k := range p.SSHKeys {
			if err := oneLine("ssh key", k); err != nil {
				return Seed{}, err
			}
			if k = strings.TrimSpace(k); k != "" {
				b.WriteString(k + "\n")
			}
		}
		files = append(files, File{"ssh_keys", []byte(b.String())})
	}
	if len(p.Packages) > 0 {
		files = append(files, File{"packages", line(strings.Join(p.Packages, " "))})
	}
	if p.Script != "" {
		files = append(files, File{"setup.sh", []byte(p.Script)})
	}
	return Seed{Label: OpenBSDLabel, Files: files}, nil
}

// netbios shortens a hostname to the 15 characters Windows allows.
func netbios(h string) string {
	h = strings.TrimRight(h, "-")
	if len(h) > 15 {
		h = strings.TrimRight(h[:15], "-")
	}
	return h
}

// psQuote quotes a string for PowerShell single-quoted literals.
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// Windows builds a cloudbase-init seed with a PowerShell user-data script.
func Windows(p Params) Seed {
	var b strings.Builder
	b.WriteString("#ps1_sysnative\n")
	b.WriteString("$ErrorActionPreference = 'Continue'\n")
	fmt.Fprintf(&b, "$user = %s\n$pw = %s\n$hostname = %s\n", psQuote(p.User), psQuote(p.Password), psQuote(netbios(p.Hostname)))
	b.WriteString(`$sec = ConvertTo-SecureString $pw -AsPlainText -Force
if (Get-LocalUser -Name $user -ErrorAction SilentlyContinue) {
  Set-LocalUser -Name $user -Password $sec -PasswordNeverExpires $true
  Enable-LocalUser -Name $user
} else {
  New-LocalUser -Name $user -Password $sec -PasswordNeverExpires -AccountNeverExpires | Out-Null
}
# Administrators and Remote Desktop Users (SIDs are language independent)
Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $user -ErrorAction SilentlyContinue
Add-LocalGroupMember -SID 'S-1-5-32-555' -Member $user -ErrorAction SilentlyContinue

# Hostname (cloudbase-init also sets it from meta-data; it reboots when needed)
if ($hostname -and $env:COMPUTERNAME -ne $hostname.ToUpper()) {
  Rename-Computer -NewName $hostname -Force -ErrorAction SilentlyContinue
}

# RDP with Network Level Authentication
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -Value 1
Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction SilentlyContinue
if (-not (Get-NetFirewallRule -Name 'tossbox-rdp' -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -Name 'tossbox-rdp' -DisplayName 'Tossbox RDP' -Direction Inbound -Protocol TCP -LocalPort 3389 -Action Allow | Out-Null
}

# OpenSSH server
if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
  Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null
}
Set-Service -Name sshd -StartupType Automatic -ErrorAction SilentlyContinue
Start-Service sshd -ErrorAction SilentlyContinue
if (-not (Get-NetFirewallRule -Name 'tossbox-sshd' -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -Name 'tossbox-sshd' -DisplayName 'Tossbox OpenSSH' -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow | Out-Null
}
New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -PropertyType String -Force | Out-Null
`)
	if len(p.SSHKeys) > 0 {
		quoted := make([]string, len(p.SSHKeys))
		for i, k := range p.SSHKeys {
			quoted[i] = psQuote(k)
		}
		fmt.Fprintf(&b, "$keys = @(%s)\n", strings.Join(quoted, ", "))
		b.WriteString(`$akf = 'C:\ProgramData\ssh\administrators_authorized_keys'
New-Item -ItemType Directory -Force -Path 'C:\ProgramData\ssh' | Out-Null
Set-Content -Path $akf -Value $keys -Encoding ascii
icacls.exe $akf /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null
`)
	}
	if p.ProductKey != "" {
		fmt.Fprintf(&b, "$key = %s\n", psQuote(p.ProductKey))
		b.WriteString(`cscript.exe //B //Nologo "$env:SystemRoot\System32\slmgr.vbs" /ipk $key
cscript.exe //B //Nologo "$env:SystemRoot\System32\slmgr.vbs" /ato
`)
	}
	return Seed{MetaData: metaData(p), UserData: []byte(b.String())}
}

// ISO renders the seed as an ISO 9660 image (volume label "cidata" with
// meta-data and user-data, or Label with Files).
func (s Seed) ISO() ([]byte, error) {
	w, err := iso9660.NewWriter()
	if err != nil {
		return nil, err
	}
	defer w.Cleanup()
	files, label := s.Files, s.Label
	if len(files) == 0 {
		files = []File{{"meta-data", s.MetaData}, {"user-data", s.UserData}}
	}
	if label == "" {
		label = "cidata"
	}
	for _, f := range files {
		if err := w.AddFile(bytes.NewReader(f.Content), f.Name); err != nil {
			return nil, err
		}
	}
	if len(s.NetworkConfig) > 0 {
		if err := w.AddFile(bytes.NewReader(s.NetworkConfig), "network-config"); err != nil {
			return nil, err
		}
	}
	var out bytes.Buffer
	if err := w.WriteTo(&out, label); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
