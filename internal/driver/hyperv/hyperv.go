// Package hyperv implements the "hyperv" driver: Generation 2 Hyper-V VMs
// on a Windows host the agent runs on (Windows 10/11 Pro or Windows Server
// with the Hyper-V role; the agent service needs administrator rights).
//
// Everything goes through PowerShell (the Hyper-V module) behind the Runner
// interface; scripts are constants and receive their arguments as JSON, so
// no untrusted text is ever part of a script. qemu-img converts qcow2/raw
// base images to VHDX once; devices get differencing disks on that parent.
//
// Untested on a real Hyper-V host: the driver is written against the
// cmdlet documentation (https://learn.microsoft.com/powershell/module/hyper-v/)
// and unit tested with a fake Runner that checks scripts and arguments.
//
// Objects:
//
//	VM "tb-<device>", Notes "tossbox:{json}" (marker, ready flag, CPU cap)
//	<path>\bases\tb-base-<hash>.vhdx    cached base image (read-only)
//	<path>\vms\tb-<device>\             VM config, tb-<device>.vhdx, cidata.iso
package hyperv

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"gopkg.in/yaml.v3"

	"github.com/finn-freitag/tb-agent/internal/cloudinit"
	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/hostinfo"
	"github.com/finn-freitag/tb-agent/internal/qimg"
	"github.com/finn-freitag/tb-agent/internal/winsec"
)

// Config is the drivers.hyperv section of node.yaml.
type Config struct {
	// Path holds base images and VM directories (default: the driver's
	// data dir, %ProgramData%\tb-agent\hyperv). Use a fast local NTFS volume.
	Path string `yaml:"path"`
	// Switch is the virtual switch VMs connect to (default "Default Switch":
	// NAT + DHCP, client Windows only). With NATSubnet set and the switch
	// missing, an internal switch of that name is created with the host at
	// the subnet's first address and a NetNat; guests then need a DHCP
	// server on that subnet (not provided).
	Switch    string `yaml:"switch"`
	NATSubnet string `yaml:"nat_subnet"`
	// AllowPrivate are private destinations "internet" devices may still
	// reach (e.g. a LAN DNS resolver). DHCP and DNS are always allowed.
	AllowPrivate []string `yaml:"allow_private"`
	// AllowIPv6 lets "internet" devices use global IPv6. Default false:
	// all guest IPv6 traffic is dropped, because the agent cannot know
	// which global prefixes are your LAN. When enabled, DenyNets should list
	// the LAN's global/ULA prefixes (fe80::/10 and fc00::/7 are always denied).
	AllowIPv6 bool `yaml:"allow_ipv6"`
	// DenyNets are extra CIDRs "internet" devices must not reach (e.g. the
	// LAN's global IPv6 prefix or other routed IPv4 ranges).
	DenyNets []string `yaml:"deny_nets"`
	// QemuImg converts base images (default "qemu-img" from PATH).
	QemuImg string `yaml:"qemu_img"`
	// PowerShell is the executable (default powershell.exe).
	PowerShell string `yaml:"powershell"`
	// StopTimeout is how long a graceful shutdown may take (default 90s).
	StopTimeout time.Duration `yaml:"stop_timeout"`
	Families    []string      `yaml:"families"` // default [linux, windows]
	Windows     WindowsConfig `yaml:"windows"`
}

// WindowsConfig tunes the firmware of VMs.
type WindowsConfig struct {
	SecureBoot *bool `yaml:"secure_boot"` // default true (template MicrosoftWindows)
	TPM        *bool `yaml:"tpm"`         // default true (local key protector, vTPM)
	// LinuxSecureBoot: Secure Boot with the "Microsoft UEFI Certificate
	// Authority" template for Linux guests (default true; distributions
	// without a Microsoft-signed shim need template param hyperv.secure_boot=off).
	LinuxSecureBoot *bool `yaml:"linux_secure_boot"`
}

func boolOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func init() {
	driver.Register("hyperv", func(env driver.Env, cfg *yaml.Node) (driver.Driver, error) {
		var c Config
		if err := driver.DecodeConfig(cfg, &c); err != nil {
			return nil, fmt.Errorf("hyperv: config: %w", err)
		}
		return New(env, c, nil)
	})
}

// Secure Boot templates (Set-VMFirmware -SecureBootTemplate).
const (
	templateWindows = "MicrosoftWindows"
	templateLinux   = "MicrosoftUEFICertificateAuthority"
)

const notesPrefix = "tossbox:"

var idRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,40}$`)

// Driver is the hyperv driver.
type Driver struct {
	env driver.Env
	cfg Config
	log *slog.Logger
	ps  Runner
	// exec runs external programs (qemu-img); replaced in tests.
	exec func(ctx context.Context, name string, args ...string) ([]byte, error)
	// cores is the host's logical processor count (CPU cap math).
	cores int

	baseMu sync.Mutex
}

// New creates the driver. ps may be nil (real PowerShell).
func New(env driver.Env, c Config, ps Runner) (*Driver, error) {
	if c.Path == "" {
		c.Path = env.DataDir
	}
	if c.Path == "" {
		return nil, errors.New("hyperv: path is required")
	}
	if c.Switch == "" {
		c.Switch = "Default Switch"
	}
	if c.NATSubnet != "" {
		p, err := netip.ParsePrefix(c.NATSubnet)
		if err != nil || !p.Addr().Is4() || p.Bits() > 29 {
			return nil, fmt.Errorf("hyperv: nat_subnet %q must be an IPv4 prefix of /29 or larger", c.NATSubnet)
		}
	}
	for _, a := range c.AllowPrivate {
		if _, err := netip.ParsePrefix(a); err != nil {
			return nil, fmt.Errorf("hyperv: allow_private %q: want CIDR", a)
		}
	}
	for _, a := range c.DenyNets {
		if _, err := netip.ParsePrefix(a); err != nil {
			return nil, fmt.Errorf("hyperv: deny_nets %q: want CIDR", a)
		}
	}
	if c.QemuImg == "" {
		c.QemuImg = "qemu-img"
	}
	if c.PowerShell == "" {
		c.PowerShell = "powershell.exe"
		if runtime.GOOS != "windows" {
			c.PowerShell = "pwsh"
		}
	}
	if c.StopTimeout <= 0 {
		c.StopTimeout = 90 * time.Second
	}
	if len(c.Families) == 0 {
		c.Families = []string{"linux", "windows"}
	}
	if ps == nil {
		ps = psRunner{exe: c.PowerShell}
	}
	log := env.Log
	if log == nil {
		log = slog.Default()
	}
	return &Driver{env: env, cfg: c, log: log, ps: ps, exec: runExec, cores: int(hostinfo.Cores())}, nil
}

func runExec(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s: %w", filepath.Base(name), err)
	}
	return out, nil
}

// Name implements driver.Driver.
func (d *Driver) Name() string { return "hyperv" }

// --- paths --------------------------------------------------------------------

func vmName(id string) string { return driver.DomainName(id) }

func (d *Driver) vmDir(id string) string    { return filepath.Join(d.cfg.Path, "vms", vmName(id)) }
func (d *Driver) diskPath(id string) string { return filepath.Join(d.vmDir(id), vmName(id)+".vhdx") }
func (d *Driver) seedPath(id string) string { return filepath.Join(d.vmDir(id), "cidata.iso") }
func (d *Driver) basesDir() string          { return filepath.Join(d.cfg.Path, "bases") }

// --- PowerShell helpers -------------------------------------------------------

// vmInfo is the JSON of the Info function in scripts.go.
type vmInfo struct {
	Name     string `json:"name"`
	Notes    string `json:"notes"`
	State    string `json:"state"`
	CPU      int    `json:"cpu"`
	VCPUs    int    `json:"vcpus"`
	RAMMB    int64  `json:"ramMb"`
	MemMB    int64  `json:"memMb"`
	IP       string `json:"ip"`
	Disk     string `json:"disk"`
	FileSize int64  `json:"fileSize"`
	Size     int64  `json:"size"`
}

// notesMeta is the JSON after "tossbox:" in the VM notes.
type notesMeta struct {
	Device string `json:"device"`
	Family string `json:"family,omitempty"`
	Ready  bool   `json:"ready"`
	CPUCap int32  `json:"cpu_cap,omitempty"`
}

func encodeNotes(m notesMeta) string {
	b, _ := json.Marshal(m)
	return notesPrefix + string(b)
}

func parseNotes(s string) (notesMeta, bool) {
	var m notesMeta
	if !strings.HasPrefix(s, notesPrefix) {
		return m, false
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(s, notesPrefix)), &m); err != nil {
		return m, false
	}
	return m, true
}

func (d *Driver) run(ctx context.Context, script string, args any) ([]byte, error) {
	return d.ps.Run(ctx, script, args)
}

func (d *Driver) get(ctx context.Context, id string) (*vmInfo, error) {
	out, err := d.run(ctx, scriptGet, map[string]any{"name": vmName(id)})
	if err != nil {
		return nil, fmt.Errorf("hyperv: get %s: %w", vmName(id), err)
	}
	if len(out) == 0 || string(out) == "null" {
		return nil, nil
	}
	var vi vmInfo
	if err := json.Unmarshal(out, &vi); err != nil {
		return nil, fmt.Errorf("hyperv: parse VM info: %w", err)
	}
	return &vi, nil
}

func (d *Driver) vhdSize(ctx context.Context, p string) (int64, error) {
	out, err := d.run(ctx, scriptVHDSize, map[string]any{"path": p})
	if err != nil {
		return 0, err
	}
	return parseSize(out)
}

func parseSize(out []byte) (int64, error) {
	var r struct {
		Size int64 `json:"size"`
	}
	if err := json.Unmarshal(out, &r); err != nil {
		return 0, fmt.Errorf("hyperv: parse disk size: %w", err)
	}
	return r.Size, nil
}

// --- capabilities -------------------------------------------------------------

// Capabilities implements driver.Driver.
func (d *Driver) Capabilities(ctx context.Context) *agentv1.DriverCapabilities {
	caps := &agentv1.DriverCapabilities{
		Name:            "hyperv",
		Families:        d.cfg.Families,
		Services:        []string{"ssh", "rdp", "http", "https"},
		Healthy:         true,
		NetworkPolicies: []string{driver.PolicyInternet},
		Resize:          d.ResizeCapabilities(),
	}
	out, err := d.run(ctx, scriptProbe, map[string]any{"switch": d.cfg.Switch})
	if err != nil {
		caps.Healthy, caps.Message = false, "Hyper-V: "+err.Error()
		return caps
	}
	var p struct {
		Cores        int  `json:"cores"`
		ACL          bool `json:"acl"`
		SwitchExists bool `json:"switchExists"`
	}
	if err := json.Unmarshal(out, &p); err != nil {
		caps.Healthy, caps.Message = false, "Hyper-V: unexpected probe output"
		return caps
	}
	if p.Cores > 0 {
		d.cores = p.Cores
	}
	caps.Backups, caps.BackupArtifacts, caps.ImageCapture = true, true, true
	var notes []string
	if p.ACL {
		caps.NetworkPolicies = append(caps.NetworkPolicies, driver.PolicyOffline)
	} else {
		notes = append(notes, "Add-VMNetworkAdapterExtendedAcl missing: network policies are not enforced")
	}
	if !p.SwitchExists && d.cfg.NATSubnet == "" {
		caps.Healthy = false
		notes = append(notes, fmt.Sprintf("virtual switch %q does not exist (set nat_subnet to create one)", d.cfg.Switch))
	}
	if _, err := exec.LookPath(d.cfg.QemuImg); err != nil {
		notes = append(notes, "qemu-img not found: only VHDX images can be used")
	}
	caps.Message = strings.Join(notes, "; ")
	return caps
}

// --- ensure -------------------------------------------------------------------

// Ensure implements driver.Driver.
func (d *Driver) Ensure(ctx context.Context, spec *agentv1.DeviceSpec, report driver.Reporter) error {
	id := spec.GetDeviceId()
	if !idRe.MatchString(id) {
		return fmt.Errorf("hyperv: invalid device id %q", id)
	}
	vi, err := d.get(ctx, id)
	if err != nil {
		return err
	}
	if vi != nil {
		m, ours := parseNotes(vi.Notes)
		if !ours {
			return fmt.Errorf("hyperv: a VM named %s exists but was not created by Tossbox", vi.Name)
		}
		if !m.Ready { // interrupted create
			d.log.Warn("recreating half-created VM", "device", id)
			if err := d.destroy(ctx, id); err != nil {
				return err
			}
			vi = nil
		}
	}
	if vi == nil {
		if err := d.create(ctx, spec, report); err != nil {
			return err
		}
		if vi, err = d.get(ctx, id); err != nil || vi == nil {
			return fmt.Errorf("hyperv: VM %s vanished after create: %v", vmName(id), err)
		}
	}
	running := vi.State == "Running" || vi.State == "Starting" || vi.State == "Stopping" || vi.State == "Paused"
	switch spec.GetPower() {
	case agentv1.PowerState_POWER_STATE_STOPPED:
		if running {
			report(agentv1.DeviceState_DEVICE_STATE_STOPPING, "Shutting down")
			return d.shutdown(ctx, id)
		}
	default:
		if vi.State != "Running" {
			report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Booting")
			if _, err := d.run(ctx, scriptPower, map[string]any{"name": vmName(id), "action": "start"}); err != nil {
				return fmt.Errorf("hyperv: start %s: %w", vmName(id), err)
			}
		}
	}
	return nil
}

// shutdown asks the guest to shut down (integration services) and turns
// the VM off if that fails or takes longer than stop_timeout.
func (d *Driver) shutdown(ctx context.Context, id string) error {
	sctx, cancel := context.WithTimeout(ctx, d.cfg.StopTimeout)
	_, err := d.run(sctx, scriptPower, map[string]any{"name": vmName(id), "action": "stop"})
	cancel()
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	d.log.Info("guest did not shut down, turning off", "device", id, "err", err)
	if _, err := d.run(ctx, scriptPower, map[string]any{"name": vmName(id), "action": "off"}); err != nil {
		return fmt.Errorf("hyperv: power off %s: %w", vmName(id), err)
	}
	return nil
}

// firmware picks the Secure Boot template ("off" or a template name) and
// whether the VM gets a vTPM.
func (d *Driver) firmware(spec *agentv1.DeviceSpec) (secureBoot string, tpm bool, err error) {
	tpl := spec.GetTemplate()
	// Precedence (low to high): node config, generic template params
	// (secure_boot, tpm; same meaning as for the proxmox driver),
	// hyperv.* template params, hyperv.* device params.
	param := func(key string) string {
		v := strings.ToLower(tpl.GetParams()[key])
		if x := strings.ToLower(tpl.GetParams()["hyperv."+key]); x != "" {
			v = x
		}
		if x := strings.ToLower(spec.GetParams()["hyperv."+key]); x != "" {
			v = x
		}
		return v
	}
	on := templateLinux
	switch tpl.GetFamily() {
	case "windows":
		on = templateWindows
		secureBoot, tpm = on, boolOr(d.cfg.Windows.TPM, true)
		if !boolOr(d.cfg.Windows.SecureBoot, true) {
			secureBoot = "off"
		}
	case "linux":
		secureBoot = on
		if !boolOr(d.cfg.Windows.LinuxSecureBoot, true) {
			secureBoot = "off"
		}
	default:
		return "", false, fmt.Errorf("hyperv: family %q is not supported", tpl.GetFamily())
	}
	switch v := param("secure_boot"); v {
	case "":
	case "off", "false", "0":
		secureBoot = "off"
	case "on", "true", "1":
		secureBoot = on
	default:
		return "", false, fmt.Errorf("hyperv: invalid secure_boot %q (want on or off)", v)
	}
	switch v := param("tpm"); v {
	case "":
	case "off", "false", "0":
		tpm = false
	case "on", "true", "1":
		tpm = true
	default:
		return "", false, fmt.Errorf("hyperv: invalid tpm %q (want on or off)", v)
	}
	return secureBoot, tpm, nil
}

// capMax converts the node-wide CPU cap percent into Set-VMProcessor
// -Maximum (percent of the VM's own processors, 1-99; 0 = no cap).
func (d *Driver) capMax(capPct int32, vcpus int32) int {
	if capPct <= 0 || vcpus <= 0 || d.cores <= 0 {
		return 0
	}
	m := int(float64(capPct)*float64(d.cores)/float64(vcpus) + 0.5)
	switch {
	case m < 1:
		return 1
	case m >= 100:
		return 0
	}
	return m
}

type createArgs struct {
	Name       string `json:"name"`
	Dir        string `json:"dir"`
	Disk       string `json:"disk"`
	Parent     string `json:"parent,omitempty"`
	ImportFrom string `json:"importFrom,omitempty"`
	SizeBytes  int64  `json:"sizeBytes"`
	VCPUs      int32  `json:"vcpus"`
	RAMBytes   int64  `json:"ramBytes"`
	Switch     string `json:"switch"`
	ISO        string `json:"iso,omitempty"`
	Notes      string `json:"notes"`
	SecureBoot string `json:"secureBoot"`
	TPM        bool   `json:"tpm"`
	CapMax     int    `json:"capMax"`
}

func (d *Driver) newCreateArgs(spec *agentv1.DeviceSpec, secureBoot string, tpm bool) createArgs {
	id := spec.GetDeviceId()
	r := spec.GetResources()
	vcpus, ram := r.GetVcpus(), r.GetRamMb()
	if vcpus < 1 {
		vcpus = 2
	}
	if ram < 512 {
		ram = 2048
	}
	return createArgs{
		Name: vmName(id), Dir: d.vmDir(id), Disk: d.diskPath(id),
		SizeBytes: r.GetStorageGb() << 30, VCPUs: vcpus, RAMBytes: ram << 20,
		Switch: d.cfg.Switch, SecureBoot: secureBoot, TPM: tpm,
		CapMax: d.capMax(r.GetCpuCapPercent(), vcpus),
	}
}

func (d *Driver) notes(spec *agentv1.DeviceSpec, ready bool) string {
	return encodeNotes(notesMeta{Device: spec.GetDeviceId(), Family: spec.GetTemplate().GetFamily(), Ready: ready, CPUCap: spec.GetResources().GetCpuCapPercent()})
}

func (d *Driver) create(ctx context.Context, spec *agentv1.DeviceSpec, report driver.Reporter) error {
	id := spec.GetDeviceId()
	tpl := spec.GetTemplate()
	policy, err := driver.NetworkPolicy(spec)
	if err != nil {
		return err
	}
	secureBoot, tpm, err := d.firmware(spec)
	if err != nil {
		return err
	}
	profile := tpl.GetGuestProfile()
	if profile == "windows-unattend" {
		return errors.New("hyperv: guest profile windows-unattend is not supported (use a golden image with cloudbase-init)")
	}

	// 1. Base image (converted to VHDX once).
	report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Fetching image")
	local, err := d.env.Images.Fetch(ctx, tpl.GetImage(), func(done, total int64) {
		if total > 0 {
			report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, fmt.Sprintf("Downloading image (%d%%)", done*100/total))
		} else {
			report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, fmt.Sprintf("Downloading image (%d MB)", done>>20))
		}
	})
	if err != nil {
		return err
	}
	base, err := d.ensureBase(ctx, tpl.GetImage(), local, report)
	if err != nil {
		return err
	}

	// 2. Switch.
	if err := d.ensureSwitch(ctx); err != nil {
		return err
	}

	// 3. Seed.
	report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Creating VM")
	if err := d.protectPath(); err != nil {
		return err
	}
	if err := os.MkdirAll(d.vmDir(id), 0o755); err != nil {
		return err
	}
	cleanup := func(e error) error {
		if derr := d.destroy(context.WithoutCancel(ctx), id); derr != nil {
			d.log.Warn("cleanup after failed create", "device", id, "err", derr)
		}
		return e
	}
	args := d.newCreateArgs(spec, secureBoot, tpm)
	args.Parent = base
	args.Notes = d.notes(spec, false)
	if profile != "none" {
		_, password := driver.Credentials(spec)
		productKey := ""
		if tpl.GetFamily() == "windows" {
			if productKey, err = d.env.Licenses.Resolve(id, spec.GetLicense()); err != nil {
				return cleanup(err)
			}
		}
		seed, err := cloudinit.ForProfile(profile, cloudinit.Params{
			InstanceID: id, Hostname: spec.GetHostname(), User: tpl.GetDefaultUser(), Password: password,
			SSHKeys: spec.GetSshAuthorizedKeys(), ProductKey: productKey, HyperVGuest: true,
		}.WithTemplate(tpl.GetParams()))
		if err != nil {
			return cleanup(err)
		}
		iso, err := seed.ISO()
		if err != nil {
			return cleanup(err)
		}
		if err := os.WriteFile(d.seedPath(id), iso, 0o600); err != nil {
			return cleanup(err)
		}
		args.ISO = d.seedPath(id)
	}

	// 4. VM, network policy, ready marker.
	if _, err := d.run(ctx, scriptCreate, args); err != nil {
		return cleanup(fmt.Errorf("hyperv: create VM: %w", err))
	}
	if err := d.applyPolicy(ctx, id, policy); err != nil {
		return cleanup(err)
	}
	if _, err := d.run(ctx, scriptSetNotes, map[string]any{"name": vmName(id), "notes": d.notes(spec, true)}); err != nil {
		return cleanup(fmt.Errorf("hyperv: mark VM: %w", err))
	}
	d.log.Info("device created", "device", id, "template", tpl.GetId())
	return nil
}

// protectPath restricts the driver's path (seed ISOs with passwords, VM
// disks) to SYSTEM and Administrators. Hyper-V adds the ACEs its VM worker
// processes need to the files it attaches (VHDX, ISO) itself. A no-op
// outside Windows.
func (d *Driver) protectPath() error {
	if err := os.MkdirAll(d.cfg.Path, 0o755); err != nil {
		return err
	}
	return winsec.Protect(d.cfg.Path)
}

// ensureSwitch creates the managed NAT switch if nat_subnet is configured.
func (d *Driver) ensureSwitch(ctx context.Context) error {
	if d.cfg.NATSubnet == "" {
		return nil
	}
	p, _ := netip.ParsePrefix(d.cfg.NATSubnet)
	p = p.Masked()
	if _, err := d.run(ctx, scriptSwitch, map[string]any{
		"switch": d.cfg.Switch, "subnet": p.String(), "gateway": p.Addr().Next().String(), "prefix": p.Bits(),
	}); err != nil {
		return fmt.Errorf("hyperv: switch %q: %w", d.cfg.Switch, err)
	}
	return nil
}

// --- images -------------------------------------------------------------------

// imageFormat detects the disk image format by magic number.
func imageFormat(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return "raw", nil
	}
	switch {
	case string(hdr[:4]) == "QFI\xfb":
		return "qcow2", nil
	case string(hdr) == "vhdxfile":
		return "vhdx", nil
	case string(hdr) == "conectix":
		return "vpc", nil
	}
	return "raw", nil
}

// ensureBase returns the cached read-only VHDX of the image, converting it
// with qemu-img on first use (VHDX files are used as they are). The cache
// key is url and sha256 only: like the agent's image cache (internal/images)
// and the libvirt driver's base volumes, a moving URL ("latest") stays
// pinned to its first download until a new sha256 is pinned.
func (d *Driver) ensureBase(ctx context.Context, img *agentv1.ImageSpec, local string, report driver.Reporter) (string, error) {
	h := sha256.Sum256([]byte(img.GetUrl() + "|" + img.GetSha256()))
	dst := filepath.Join(d.basesDir(), "tb-base-"+hex.EncodeToString(h[:8])+".vhdx")
	d.baseMu.Lock()
	defer d.baseMu.Unlock()
	if _, err := os.Stat(dst); err == nil {
		return dst, nil
	}
	if err := os.MkdirAll(d.basesDir(), 0o755); err != nil {
		return "", err
	}
	format, err := imageFormat(local)
	if err != nil {
		return "", err
	}
	tmp := dst + ".tmp"
	defer os.Remove(tmp)
	if format == "vhdx" {
		report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Importing image")
		if err := copyFile(local, tmp); err != nil {
			return "", err
		}
	} else {
		if format == "qcow2" {
			// qemu-img would follow a backing or external data file as
			// the agent's user and bake its contents into the VHDX.
			if _, err := qimg.Check(ctx, local, "qcow2"); err != nil {
				return "", fmt.Errorf("hyperv: base image: %w", err)
			}
		}
		report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Converting image to VHDX")
		if _, err := d.exec(ctx, d.cfg.QemuImg, "convert", "-f", format, "-O", "vhdx", "-o", "subformat=dynamic", local, tmp); err != nil {
			return "", fmt.Errorf("hyperv: convert image (is qemu-img installed? see docs/drivers/hyperv.md): %w", err)
		}
	}
	if err := os.Rename(tmp, dst); err != nil {
		return "", err
	}
	_ = os.Chmod(dst, 0o444) // read-only parent of the differencing disks
	return dst, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// --- network policy -----------------------------------------------------------

// aclRule is one Add-VMNetworkAdapterExtendedAcl call. Higher weights win.
type aclRule struct {
	Action     string `json:"action"`    // Allow | Deny
	Direction  string `json:"direction"` // Inbound | Outbound
	Weight     int    `json:"weight"`
	Protocol   string `json:"protocol,omitempty"`
	RemoteIP   string `json:"remoteIP,omitempty"`
	RemotePort int    `json:"remotePort,omitempty"`
	LocalPort  int    `json:"localPort,omitempty"`
	Stateful   bool   `json:"stateful,omitempty"`
}

var privateNets = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"}

// aclRules builds the port ACLs of a network policy.
//
//	offline:  inbound allowed (stateful, so the agent's forwarded
//	          connections get their replies), DHCPv4 allowed (client port
//	          68 to the broadcast address and the NAT gateway only), all
//	          other outbound traffic (including all IPv6) denied.
//	internet: as offline, but outbound to the internet is allowed; private
//	          ranges, link-local, deny_nets and (unless allow_ipv6) all of
//	          IPv6 are denied except DNS and allow_private.
func (d *Driver) aclRules(policy string) []aclRule {
	rules := []aclRule{
		{Action: "Allow", Direction: "Inbound", Weight: 1000, Protocol: "TCP", Stateful: true},
		{Action: "Allow", Direction: "Inbound", Weight: 1000, Protocol: "UDP", Stateful: true},
		{Action: "Allow", Direction: "Inbound", Weight: 1000, Protocol: "ICMP"},
		// DHCPv4 client: discover/request/rebind go to the broadcast address.
		{Action: "Allow", Direction: "Outbound", Weight: 900, Protocol: "UDP", LocalPort: 68, RemotePort: 67, RemoteIP: "255.255.255.255/32"},
	}
	if p, err := netip.ParsePrefix(d.cfg.NATSubnet); err == nil { // unicast renewals to the managed gateway
		rules = append(rules, aclRule{Action: "Allow", Direction: "Outbound", Weight: 900, Protocol: "UDP", LocalPort: 68, RemotePort: 67,
			RemoteIP: p.Masked().Addr().Next().String() + "/32"})
	}
	if policy == driver.PolicyOffline {
		return append(rules, aclRule{Action: "Deny", Direction: "Outbound", Weight: 1})
	}
	for _, p := range d.cfg.AllowPrivate {
		rules = append(rules, aclRule{Action: "Allow", Direction: "Outbound", Weight: 800, RemoteIP: p})
	}
	rules = append(rules,
		aclRule{Action: "Allow", Direction: "Outbound", Weight: 700, Protocol: "UDP", RemotePort: 53},
		aclRule{Action: "Allow", Direction: "Outbound", Weight: 700, Protocol: "TCP", RemotePort: 53},
	)
	deny := append(slices.Clone(privateNets), d.cfg.DenyNets...)
	if !d.cfg.AllowIPv6 {
		deny = append(deny, "::/0")
	}
	for _, p := range deny {
		rules = append(rules, aclRule{Action: "Deny", Direction: "Outbound", Weight: 100, RemoteIP: p})
	}
	return append(rules, aclRule{Action: "Allow", Direction: "Outbound", Weight: 1})
}

func (d *Driver) applyPolicy(ctx context.Context, id, policy string) error {
	if _, err := d.run(ctx, scriptACL, map[string]any{"name": vmName(id), "rules": d.aclRules(policy)}); err != nil {
		return fmt.Errorf("hyperv: network policy: %w", err)
	}
	return nil
}

// --- destroy / list / status --------------------------------------------------

// Destroy implements driver.Driver.
func (d *Driver) Destroy(ctx context.Context, deviceID string) error {
	if !idRe.MatchString(deviceID) {
		return fmt.Errorf("hyperv: invalid device id %q", deviceID)
	}
	vi, err := d.get(ctx, deviceID)
	if err != nil {
		return err
	}
	if vi != nil {
		if _, ours := parseNotes(vi.Notes); !ours {
			return fmt.Errorf("hyperv: refusing to delete %s: not created by Tossbox", vi.Name)
		}
	}
	if err := d.destroy(ctx, deviceID); err != nil {
		return err
	}
	d.env.Licenses.Release(deviceID)
	return nil
}

func (d *Driver) destroy(ctx context.Context, id string) error {
	if _, err := d.run(ctx, scriptDestroy, map[string]any{"name": vmName(id), "dir": d.vmDir(id)}); err != nil {
		return fmt.Errorf("hyperv: destroy %s: %w", vmName(id), err)
	}
	return nil
}

// List implements driver.Driver.
func (d *Driver) List(ctx context.Context) ([]*agentv1.DeviceStatus, error) {
	out, err := d.run(ctx, scriptList, struct{}{})
	if err != nil {
		return nil, fmt.Errorf("hyperv: list: %w", err)
	}
	var vms []vmInfo
	if len(out) > 0 {
		if err := json.Unmarshal(out, &vms); err != nil {
			return nil, fmt.Errorf("hyperv: parse VM list: %w", err)
		}
	}
	var res []*agentv1.DeviceStatus
	for i := range vms {
		m, ok := parseNotes(vms[i].Notes)
		if !ok || m.Device == "" || !m.Ready {
			continue
		}
		res = append(res, d.status(&vms[i], m.Device))
	}
	return res, nil
}

// Status implements driver.Driver.
func (d *Driver) Status(ctx context.Context, deviceID string) (*agentv1.DeviceStatus, error) {
	vi, err := d.get(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	if vi == nil {
		return &agentv1.DeviceStatus{DeviceId: deviceID, State: agentv1.DeviceState_DEVICE_STATE_DESTROYED, UpdatedUnix: time.Now().Unix()}, nil
	}
	return d.status(vi, deviceID), nil
}

func (d *Driver) status(vi *vmInfo, id string) *agentv1.DeviceStatus {
	s := &agentv1.DeviceStatus{DeviceId: id, UpdatedUnix: time.Now().Unix(), StorageUsedMb: vi.FileSize >> 20}
	switch vi.State {
	case "Running", "RunningCritical":
		s.State = agentv1.DeviceState_DEVICE_STATE_RUNNING
	case "Starting", "Resuming", "Saving", "Pausing", "Reset":
		s.State = agentv1.DeviceState_DEVICE_STATE_PENDING
	case "Stopping", "ShuttingDown":
		s.State = agentv1.DeviceState_DEVICE_STATE_STOPPING
	case "Off", "Saved", "OffCritical", "Paused", "SavedCritical", "PausedCritical":
		s.State = agentv1.DeviceState_DEVICE_STATE_STOPPED
		if vi.State == "Paused" || vi.State == "Saved" {
			s.Message = strings.ToLower(vi.State)
		}
	case "FastSaved", "FastSaving", "Critical", "Other":
		s.State = agentv1.DeviceState_DEVICE_STATE_FAILED
		s.Message = "VM state " + vi.State
	default:
		s.State = agentv1.DeviceState_DEVICE_STATE_PENDING
	}
	if s.State == agentv1.DeviceState_DEVICE_STATE_RUNNING {
		s.InternalIp = vi.IP
		s.MemoryUsedMb = vi.MemMB
		// Hyper-V reports the load as a percentage of the VM's processors.
		if d.cores > 0 && vi.VCPUs > 0 {
			s.CpuUsedPercent = min(100, float64(vi.CPU)*float64(vi.VCPUs)/float64(d.cores))
		}
	}
	return s
}
