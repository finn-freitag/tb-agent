// Package proxmox implements the "proxmox" driver: QEMU VMs on an existing
// Proxmox VE host or cluster, managed purely through the PVE REST API with
// an API token (no libvirt, no SSH). The agent can run on a PVE node or on
// any machine that reaches the API and routes to the VM bridge network.
//
// Untested against a real Proxmox VE: the driver is developed against the
// API documentation (https://pve.proxmox.com/pve-docs/api-viewer/) and unit
// tested with a fake API server (fakepve_test.go). It targets PVE 8.4+
// (storage content type "import" for disk images).
//
// Objects:
//
//	VM "tb-<device>", tags <tag> (default "tossbox"), VMID from vmid_min..vmid_max
//	<image_storage>:import/tb-base-<hash>.<qcow2|raw>   base image (cached)
//	<image_storage>:iso/tb-<device>-cidata.iso         NoCloud seed
package proxmox

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"gopkg.in/yaml.v3"

	"github.com/finn-freitag/tb-agent/internal/cloudinit"
	"github.com/finn-freitag/tb-agent/internal/driver"
)

// Config is the drivers.proxmox section of node.yaml.
type Config struct {
	// APIURL is the PVE API, e.g. https://pve1.lan:8006 (/api2/json is added).
	APIURL string `yaml:"api_url"`
	// TokenID is user@realm!tokenname; TokenSecret the token UUID, or
	// TokenSecretFile a file containing it.
	TokenID         string `yaml:"token_id"`
	TokenSecret     string `yaml:"token_secret"`
	TokenSecretFile string `yaml:"token_secret_file"`
	// TLSFingerprint pins the API certificate (SHA-256, as shown by
	// `pvenode cert info`); CAFile trusts a CA instead. Default: system roots.
	TLSFingerprint string `yaml:"tls_fingerprint"`
	CAFile         string `yaml:"ca_file"`
	// Nodes are the PVE nodes devices may be placed on (required). New
	// VMs go to the online node with the most free memory.
	Nodes []string `yaml:"nodes"`
	// Storage holds VM disks, EFI vars and TPM state (default local-lvm).
	Storage string `yaml:"storage"`
	// ImageStorage holds base images (content "import") and seed ISOs
	// (content "iso") (default local).
	ImageStorage string `yaml:"image_storage"`
	// BackupStorage enables backups: vzdump archives (content "backup").
	BackupStorage string `yaml:"backup_storage"`
	// Bridge the VMs' NIC attaches to (default vmbr0) and optional VLAN tag.
	Bridge string `yaml:"bridge"`
	VLAN   int    `yaml:"vlan"`
	// VMIDMin/VMIDMax: the VMID range Tossbox uses (default 90000-99999).
	VMIDMin int `yaml:"vmid_min"`
	VMIDMax int `yaml:"vmid_max"`
	// Tag marks Tossbox VMs (default "tossbox"); only VMs with this tag,
	// a tb- name and a VMID in range are ever touched. Pool optionally adds
	// them to a resource pool.
	Tag  string `yaml:"tag"`
	Pool string `yaml:"pool"`
	// Firewall enforces network policies with the PVE firewall per VM
	// (default true; needs the datacenter firewall enabled to take effect).
	Firewall *bool `yaml:"firewall"`
	// AllowPrivate are private destinations "internet" devices may still
	// reach (e.g. a LAN DNS resolver or proxy). DHCP and DNS are always allowed.
	AllowPrivate []string `yaml:"allow_private"`
	// AllowIPv6 lets "internet" devices use global IPv6. Default false:
	// guest IPv6 is dropped (outside NDP), because the agent cannot know
	// which global prefixes are your LAN. When enabled, list the LAN's
	// global/ULA prefixes in DenyNets (fe80::/10 and fc00::/7 are always denied).
	AllowIPv6 bool `yaml:"allow_ipv6"`
	// DenyNets are extra CIDRs "internet" devices must not reach.
	DenyNets []string `yaml:"deny_nets"`
	// CloudInit: "seed-iso" (default): the agent's NoCloud seed uploaded as
	// ISO (all guest profiles, packages and scripts); "pve": PVE's built-in
	// cloud-init drive (ciuser/cipassword/sshkeys/ipconfig0; cloud-init
	// templates without packages/script only, others fall back to seed-iso).
	CloudInit string `yaml:"cloud_init"`
	// CPUType is the QEMU CPU model (default host).
	CPUType string `yaml:"cpu_type"`
	// Families offered (default [linux, windows]).
	Families []string      `yaml:"families"`
	Windows  WindowsConfig `yaml:"windows"`
}

// WindowsConfig tunes Windows guests.
type WindowsConfig struct {
	SecureBoot *bool  `yaml:"secure_boot"` // default true (pre-enrolled Microsoft keys)
	TPM        *bool  `yaml:"tpm"`         // default true (tpmstate0 v2.0)
	DiskBus    string `yaml:"disk_bus"`    // default virtio (virtio-scsi; golden image needs VirtIO drivers)
	NetModel   string `yaml:"net_model"`   // default virtio
}

func boolOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func init() {
	driver.Register("proxmox", func(env driver.Env, cfg *yaml.Node) (driver.Driver, error) {
		var c Config
		if err := driver.DecodeConfig(cfg, &c); err != nil {
			return nil, fmt.Errorf("proxmox: config: %w", err)
		}
		return New(env, c)
	})
}

// privateNets are blocked for "internet" devices.
var privateNets = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)

// Driver is the proxmox driver.
type Driver struct {
	env driver.Env
	cfg Config
	log *slog.Logger
	api *client

	baseMu sync.Mutex // serializes base image imports
	idMu   sync.Mutex // serializes VMID allocation + create

	resMu   sync.Mutex
	resAt   time.Time
	resList []resource
}

// New creates the driver.
func New(env driver.Env, c Config) (*Driver, error) {
	if c.APIURL == "" {
		return nil, errors.New("proxmox: api_url is required")
	}
	if len(c.Nodes) == 0 {
		return nil, errors.New("proxmox: nodes is required (PVE node names devices may run on)")
	}
	if c.TokenSecret == "" && c.TokenSecretFile != "" {
		b, err := os.ReadFile(c.TokenSecretFile)
		if err != nil {
			return nil, fmt.Errorf("proxmox: token_secret_file: %w", err)
		}
		c.TokenSecret = strings.TrimSpace(string(b))
	}
	tc, err := tlsConfig(c.TLSFingerprint, c.CAFile, false)
	if err != nil {
		return nil, err
	}
	api, err := newClient(c.APIURL, c.TokenID, c.TokenSecret, tc)
	if err != nil {
		return nil, err
	}
	if c.Storage == "" {
		c.Storage = "local-lvm"
	}
	if c.ImageStorage == "" {
		c.ImageStorage = "local"
	}
	if c.Bridge == "" {
		c.Bridge = "vmbr0"
	}
	if c.VMIDMin == 0 && c.VMIDMax == 0 {
		c.VMIDMin, c.VMIDMax = 90000, 99999
	}
	if c.VMIDMin < 100 || c.VMIDMax < c.VMIDMin || c.VMIDMax > 999999999 {
		return nil, fmt.Errorf("proxmox: invalid vmid range %d-%d", c.VMIDMin, c.VMIDMax)
	}
	if c.Tag == "" {
		c.Tag = "tossbox"
	}
	if !regexp.MustCompile(`^[a-z0-9_][a-z0-9_.+-]*$`).MatchString(c.Tag) {
		return nil, fmt.Errorf("proxmox: tag %q is not a valid PVE tag", c.Tag)
	}
	switch c.CloudInit {
	case "":
		c.CloudInit = "seed-iso"
	case "seed-iso", "pve":
	default:
		return nil, fmt.Errorf("proxmox: cloud_init must be seed-iso or pve, got %q", c.CloudInit)
	}
	if c.CPUType == "" {
		c.CPUType = "host"
	}
	if len(c.Families) == 0 {
		c.Families = []string{"linux", "windows"}
	}
	for _, cidr := range c.AllowPrivate {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			if _, err := netip.ParseAddr(cidr); err != nil {
				return nil, fmt.Errorf("proxmox: allow_private: %q is not an IP or CIDR", cidr)
			}
		}
	}
	for _, cidr := range c.DenyNets {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return nil, fmt.Errorf("proxmox: deny_nets: %q is not a CIDR", cidr)
		}
	}
	for _, s := range append([]string{c.Storage, c.ImageStorage, c.BackupStorage, c.Bridge, c.Pool}, c.Nodes...) {
		if s != "" && !nameRe.MatchString(s) {
			return nil, fmt.Errorf("proxmox: invalid name %q in config", s)
		}
	}
	if c.Windows.DiskBus == "" {
		c.Windows.DiskBus = "virtio"
	}
	if c.Windows.NetModel == "" {
		c.Windows.NetModel = "virtio"
	}
	log := env.Log
	if log == nil {
		log = slog.Default()
	}
	return &Driver{env: env, cfg: c, log: log.With("driver", "proxmox"), api: api}, nil
}

// Name implements driver.Driver.
func (d *Driver) Name() string { return "proxmox" }

func (d *Driver) firewall() bool { return boolOr(d.cfg.Firewall, true) }

// --- cluster resources -----------------------------------------------------

// resource is an entry of GET /cluster/resources.
type resource struct {
	Type    string  `json:"type"` // "qemu", "node", ...
	Node    string  `json:"node"`
	VMID    int     `json:"vmid"`
	Name    string  `json:"name"`
	Tags    string  `json:"tags"` // "a;b"
	Status  string  `json:"status"`
	Pool    string  `json:"pool"`
	MaxCPU  float64 `json:"maxcpu"`
	Mem     int64   `json:"mem"`
	MaxMem  int64   `json:"maxmem"`
	Templ   int     `json:"template"`
	CPU     float64 `json:"cpu"`
	MaxDisk int64   `json:"maxdisk"`
}

func (r resource) hasTag(t string) bool {
	return slices.Contains(strings.FieldsFunc(r.Tags, func(c rune) bool { return c == ';' || c == ',' || c == ' ' }), t)
}

// resources returns GET /cluster/resources, cached for two seconds.
func (d *Driver) resources(ctx context.Context, fresh bool) ([]resource, error) {
	d.resMu.Lock()
	defer d.resMu.Unlock()
	if !fresh && d.resList != nil && time.Since(d.resAt) < 2*time.Second {
		return d.resList, nil
	}
	var list []resource
	if err := d.api.do(ctx, http.MethodGet, "/cluster/resources", nil, &list); err != nil {
		return nil, err
	}
	d.resList, d.resAt = list, time.Now()
	return list, nil
}

func (d *Driver) invalidate() {
	d.resMu.Lock()
	d.resList = nil
	d.resMu.Unlock()
}

// vmRef locates a Tossbox VM.
type vmRef struct {
	Node string
	VMID int
	res  resource
}

func (v vmRef) path(suffix string) string {
	return "/nodes/" + url.PathEscape(v.Node) + "/qemu/" + strconv.Itoa(v.VMID) + suffix
}

// ours reports whether a cluster resource is a VM Tossbox manages and
// returns its device id.
func (d *Driver) ours(r resource) (string, bool) {
	if r.Type != "qemu" || !r.hasTag(d.cfg.Tag) || r.VMID < d.cfg.VMIDMin || r.VMID > d.cfg.VMIDMax || r.Templ == 1 {
		return "", false
	}
	id, ok := strings.CutPrefix(r.Name, "tb-")
	return id, ok && id != ""
}

// find returns the device's VM, or nil.
func (d *Driver) find(ctx context.Context, deviceID string, fresh bool) (*vmRef, error) {
	list, err := d.resources(ctx, fresh)
	if err != nil {
		return nil, err
	}
	for _, r := range list {
		if id, ok := d.ours(r); ok && id == deviceID {
			return &vmRef{Node: r.Node, VMID: r.VMID, res: r}, nil
		}
	}
	return nil, nil
}

// nodeCores returns the CPU count of a PVE node (1 if unknown).
func (d *Driver) nodeCores(ctx context.Context, node string) float64 {
	list, err := d.resources(ctx, false)
	if err == nil {
		for _, r := range list {
			if r.Type == "node" && r.Node == node && r.MaxCPU > 0 {
				return r.MaxCPU
			}
		}
	}
	return 1
}

// pickNode returns the configured online node with the most free memory.
func (d *Driver) pickNode(ctx context.Context) (string, error) {
	list, err := d.resources(ctx, true)
	if err != nil {
		return "", err
	}
	best, bestFree := "", int64(-1)
	for _, r := range list {
		if r.Type != "node" || r.Status != "online" || !slices.Contains(d.cfg.Nodes, r.Node) {
			continue
		}
		if free := r.MaxMem - r.Mem; free > bestFree {
			best, bestFree = r.Node, free
		}
	}
	if best == "" {
		return "", fmt.Errorf("proxmox: none of the nodes %v is online", d.cfg.Nodes)
	}
	return best, nil
}

// --- capabilities ----------------------------------------------------------

// Capabilities implements driver.Driver.
func (d *Driver) Capabilities(ctx context.Context) *agentv1.DriverCapabilities {
	caps := &agentv1.DriverCapabilities{
		Name:            "proxmox",
		Families:        d.cfg.Families,
		Services:        []string{"ssh", "rdp", "http", "https"},
		Healthy:         true,
		NetworkPolicies: []string{driver.PolicyInternet},
		Resize:          d.ResizeCapabilities(),
	}
	var problems []string
	var ver struct {
		Version string `json:"version"`
	}
	if err := d.api.do(ctx, http.MethodGet, "/version", nil, &ver); err != nil {
		caps.Healthy, caps.Message = false, err.Error()
		return caps
	}
	online := 0
	if list, err := d.resources(ctx, true); err == nil {
		for _, r := range list {
			if r.Type == "node" && slices.Contains(d.cfg.Nodes, r.Node) && r.Status == "online" {
				online++
			}
		}
	}
	if online == 0 {
		problems = append(problems, fmt.Sprintf("none of the nodes %v is online", d.cfg.Nodes))
	}
	for _, node := range d.cfg.Nodes {
		for _, s := range []struct{ storage, content string }{{d.cfg.Storage, "images"}, {d.cfg.ImageStorage, "import"}, {d.cfg.ImageStorage, "iso"}, {d.cfg.BackupStorage, "backup"}} {
			if s.storage == "" {
				continue
			}
			if err := d.checkStorage(ctx, node, s.storage, s.content); err != nil {
				problems = append(problems, err.Error())
			}
		}
	}
	if d.firewall() {
		if on, err := d.datacenterFirewall(ctx); err == nil && on {
			caps.NetworkPolicies = append(caps.NetworkPolicies, driver.PolicyOffline)
		} else if err == nil {
			problems = append(problems, "datacenter firewall disabled: network policies are not enforced and \"offline\" is not offered")
		}
	}
	if len(problems) > 0 {
		caps.Message = "PVE " + ver.Version + ": " + strings.Join(problems, "; ")
		// Storage/node problems make the driver unusable; firewall only limits it.
		for _, p := range problems {
			if !strings.HasPrefix(p, "datacenter firewall") {
				caps.Healthy = false
			}
		}
	}
	return caps
}

// checkStorage: GET /nodes/{node}/storage/{storage}/status.
func (d *Driver) checkStorage(ctx context.Context, node, storage, content string) error {
	var st struct {
		Active  int    `json:"active"`
		Enabled *int   `json:"enabled"`
		Content string `json:"content"`
	}
	if err := d.api.do(ctx, http.MethodGet, "/nodes/"+url.PathEscape(node)+"/storage/"+url.PathEscape(storage)+"/status", nil, &st); err != nil {
		return fmt.Errorf("storage %s on %s: %v", storage, node, err)
	}
	if st.Active != 1 {
		return fmt.Errorf("storage %s on %s is not active", storage, node)
	}
	if !slices.Contains(strings.Split(st.Content, ","), content) {
		return fmt.Errorf("storage %s on %s does not allow content %q", storage, node, content)
	}
	return nil
}

// datacenterFirewall: GET /cluster/firewall/options (enable).
func (d *Driver) datacenterFirewall(ctx context.Context) (bool, error) {
	var o struct {
		Enable int `json:"enable"`
	}
	if err := d.api.do(ctx, http.MethodGet, "/cluster/firewall/options", nil, &o); err != nil {
		return false, err
	}
	return o.Enable == 1, nil
}

// --- ensure ------------------------------------------------------------------

const provisioningTag = "tb-provisioning"

// Ensure implements driver.Driver.
func (d *Driver) Ensure(ctx context.Context, spec *agentv1.DeviceSpec, report driver.Reporter) error {
	vm, err := d.find(ctx, spec.DeviceId, true)
	if err != nil {
		return err
	}
	if vm != nil && vm.res.hasTag(provisioningTag) {
		// An interrupted create: start over.
		d.log.Info("removing half-created VM", "device", spec.DeviceId, "vmid", vm.VMID)
		if err := d.destroyVM(ctx, vm); err != nil {
			return err
		}
		vm = nil
	}
	if vm == nil {
		if vm, err = d.create(ctx, spec, report); err != nil {
			return err
		}
	}
	st, err := d.vmStatus(ctx, vm)
	if err != nil {
		return err
	}
	running := st.Status == "running"
	switch spec.Power {
	case agentv1.PowerState_POWER_STATE_STOPPED:
		if running {
			report(agentv1.DeviceState_DEVICE_STATE_STOPPING, "Shutting down")
			return d.shutdown(ctx, vm)
		}
	default:
		if running && st.QMPStatus == "paused" {
			return d.task(ctx, vm.Node, http.MethodPost, vm.path("/status/resume"), nil)
		}
		if !running {
			report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Booting")
			if err := d.task(ctx, vm.Node, http.MethodPost, vm.path("/status/start"), nil); err != nil {
				return err
			}
			d.invalidate()
		}
	}
	return nil
}

// task runs an API call that returns a task UPID and waits for it.
func (d *Driver) task(ctx context.Context, node, method, p string, form url.Values) error {
	var upid string
	if err := d.api.do(ctx, method, p, form, &upid); err != nil {
		return err
	}
	return d.api.waitTask(ctx, node, upid, nil)
}

// shutdown: POST .../status/shutdown (ACPI, forceStop after 90 s).
func (d *Driver) shutdown(ctx context.Context, vm *vmRef) error {
	err := d.task(ctx, vm.Node, http.MethodPost, vm.path("/status/shutdown"), url.Values{"timeout": {"90"}, "forceStop": {"1"}})
	d.invalidate()
	return err
}

// stop: POST .../status/stop (hard power off).
func (d *Driver) stop(ctx context.Context, vm *vmRef) error {
	err := d.task(ctx, vm.Node, http.MethodPost, vm.path("/status/stop"), nil)
	d.invalidate()
	return err
}

type vmStatus struct {
	Status    string  `json:"status"`    // running | stopped
	QMPStatus string  `json:"qmpstatus"` // running | paused | prelaunch ...
	Lock      string  `json:"lock"`
	Mem       int64   `json:"mem"`
	MaxMem    int64   `json:"maxmem"`
	CPU       float64 `json:"cpu"` // share of the VM's vCPUs (0..1)
	CPUs      float64 `json:"cpus"`
}

// vmStatus: GET /nodes/{node}/qemu/{vmid}/status/current.
func (d *Driver) vmStatus(ctx context.Context, vm *vmRef) (*vmStatus, error) {
	var st vmStatus
	if err := d.api.do(ctx, http.MethodGet, vm.path("/status/current"), nil, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// vmConfig: GET /nodes/{node}/qemu/{vmid}/config.
func (d *Driver) vmConfig(ctx context.Context, vm *vmRef) (map[string]any, error) {
	var c map[string]any
	if err := d.api.do(ctx, http.MethodGet, vm.path("/config"), nil, &c); err != nil {
		return nil, err
	}
	return c, nil
}

func cfgString(c map[string]any, k string) string {
	switch v := c[k].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

func cfgFloat(c map[string]any, k string) float64 {
	f, _ := strconv.ParseFloat(cfgString(c, k), 64)
	return f
}

// layout is how a spec maps to VM config keys.
type layout struct {
	diskKey  string // scsi0 | sata0 | ide0 | virtio0
	netModel string
	efi      bool
	tpm      bool
	secure   bool
	ostype   string
}

func (d *Driver) layoutFor(spec *agentv1.DeviceSpec) layout {
	tpl := spec.GetTemplate()
	params := tpl.GetParams()
	win := tpl.GetFamily() == "windows"
	l := layout{diskKey: "scsi0", netModel: "virtio", ostype: "l26"}
	bus := ""
	if win {
		l.ostype = "win11"
		l.efi, l.secure, l.tpm = true, boolOr(d.cfg.Windows.SecureBoot, true), boolOr(d.cfg.Windows.TPM, true)
		bus, l.netModel = d.cfg.Windows.DiskBus, d.cfg.Windows.NetModel
		if v := params["tpm"]; v != "" {
			l.tpm = v == "true"
		}
		if v := params["secure_boot"]; v != "" {
			l.secure = v == "true"
		}
	} else if tpl.GetFamily() != "linux" {
		l.ostype = "other"
	}
	if params["firmware"] == "efi" {
		l.efi = true
	}
	if v := params["disk_bus"]; v != "" {
		bus = v
	}
	if v := params["net_model"]; v != "" {
		l.netModel = v
	}
	if v := params["proxmox.ostype"]; v != "" {
		l.ostype = v
	}
	switch bus {
	case "sata":
		l.diskKey = "sata0"
	case "ide":
		l.diskKey = "ide0"
	case "virtio-blk":
		l.diskKey = "virtio0"
	}
	switch l.netModel {
	case "virtio", "e1000", "e1000e", "rtl8139", "vmxnet3":
	default:
		l.netModel = "virtio"
	}
	return l
}

func (d *Driver) seedVolume(deviceID string) string {
	return d.cfg.ImageStorage + ":iso/" + driver.DomainName(deviceID) + "-cidata.iso"
}

func (d *Driver) create(ctx context.Context, spec *agentv1.DeviceSpec, report driver.Reporter) (ref *vmRef, rerr error) {
	tpl := spec.GetTemplate()
	family := tpl.GetFamily()
	if !slices.Contains(d.cfg.Families, family) {
		return nil, fmt.Errorf("proxmox: family %q not enabled on this node", family)
	}
	if driver.WantsGPU(spec) {
		return nil, errors.New("proxmox: this node offers no GPU")
	}
	policy, err := driver.NetworkPolicy(spec)
	if err != nil {
		return nil, err
	}
	if policy == driver.PolicyOffline {
		on, err := d.datacenterFirewall(ctx)
		if err != nil {
			return nil, err
		}
		if !d.firewall() || !on {
			return nil, errors.New("proxmox: the offline network policy needs the PVE firewall (datacenter firewall enabled, drivers.proxmox.firewall)")
		}
	}
	node, err := d.pickNode(ctx)
	if err != nil {
		return nil, err
	}

	// 1. Base image in the image storage (content "import").
	report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Fetching image")
	base, err := d.ensureBase(ctx, node, tpl.GetImage(), report)
	if err != nil {
		return nil, err
	}

	// 2. Provisioning: seed ISO or PVE's cloud-init drive.
	_, password := driver.Credentials(spec)
	productKey := ""
	if family == "windows" {
		if productKey, err = d.env.Licenses.Resolve(spec.DeviceId, spec.GetLicense()); err != nil {
			return nil, err
		}
	}
	params := cloudinit.Params{
		InstanceID: spec.DeviceId, Hostname: spec.Hostname, User: tpl.GetDefaultUser(),
		Password: password, SSHKeys: spec.GetSshAuthorizedKeys(), ProductKey: productKey,
	}.WithTemplate(tpl.GetParams())
	profile := tpl.GetGuestProfile()
	usePVE := d.cfg.CloudInit == "pve" && (profile == "cloud-init" || profile == "") && len(params.Packages) == 0 && params.Script == "" && family == "linux"
	seed := ""
	if profile != "none" && !usePVE {
		s, err := cloudinit.ForProfile(profile, params)
		if err != nil {
			return nil, err
		}
		iso, err := s.ISO()
		if err != nil {
			return nil, err
		}
		report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Uploading provisioning seed")
		name := driver.DomainName(spec.DeviceId) + "-cidata.iso"
		if err := d.deleteVolume(ctx, node, d.cfg.ImageStorage, d.seedVolume(spec.DeviceId)); err != nil {
			return nil, err
		}
		// The seed carries the password: never leave it on the storage if
		// the create fails (also after a partial upload).
		defer func() {
			if rerr != nil {
				if err := d.deleteVolume(context.WithoutCancel(ctx), node, d.cfg.ImageStorage, d.seedVolume(spec.DeviceId)); err != nil {
					d.log.Warn("delete seed ISO after failed create", "device", spec.DeviceId, "err", err)
				}
			}
		}()
		upid, err := d.api.uploadFile(ctx, node, d.cfg.ImageStorage, "iso", name, int64(len(iso)), strings.NewReader(string(iso)))
		if err == nil {
			err = d.api.waitTask(ctx, node, upid, nil)
		}
		if err != nil {
			return nil, fmt.Errorf("proxmox: upload seed: %w", err)
		}
		seed = d.seedVolume(spec.DeviceId)
	}

	// 3. VM.
	report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Creating VM")
	l := d.layoutFor(spec)
	form := d.createForm(ctx, spec, node, l, base, seed)
	if usePVE {
		form.Set("ide2", d.cfg.Storage+":cloudinit")
		form.Set("citype", "nocloud")
		form.Set("ciuser", params.User)
		if params.User == "" {
			form.Set("ciuser", "tossbox")
		}
		if password != "" {
			form.Set("cipassword", password)
		}
		if len(params.SSHKeys) > 0 {
			form.Set("sshkeys", encodeSSHKeys(params.SSHKeys))
		}
		form.Set("ipconfig0", "ip=dhcp,ip6=auto")
	}
	vm, err := d.createVM(ctx, node, form)
	if err != nil {
		return nil, err
	}
	cleanup := func(e error) (*vmRef, error) {
		if derr := d.destroyVM(context.WithoutCancel(ctx), vm); derr != nil {
			d.log.Warn("cleanup after failed create", "device", spec.DeviceId, "err", derr)
		}
		return nil, e
	}

	// 4. Disk size.
	if gb := spec.GetResources().GetStorageGb(); gb > 0 {
		if err := d.growDisk(ctx, vm, l.diskKey, gb); err != nil {
			return cleanup(err)
		}
	}
	// 5. Network policy.
	if d.firewall() {
		if err := d.setupFirewall(ctx, vm, policy); err != nil {
			return cleanup(err)
		}
	}
	// 6. Done: drop the provisioning tag.
	if err := d.api.do(ctx, http.MethodPut, vm.path("/config"), url.Values{"tags": {d.cfg.Tag}}, nil); err != nil {
		return cleanup(err)
	}
	d.invalidate()
	d.log.Info("device created", "device", spec.DeviceId, "node", node, "vmid", vm.VMID, "template", tpl.GetId())
	return vm, nil
}

// createForm builds the POST /nodes/{node}/qemu parameters.
func (d *Driver) createForm(ctx context.Context, spec *agentv1.DeviceSpec, node string, l layout, base, seed string) url.Values {
	res := spec.GetResources()
	vcpus := max(res.GetVcpus(), 1)
	mem := res.GetRamMb()
	if mem <= 0 {
		mem = 1024
	}
	f := url.Values{}
	f.Set("name", driver.DomainName(spec.DeviceId))
	f.Set("tags", d.cfg.Tag+";"+provisioningTag)
	f.Set("description", fmt.Sprintf("Tossbox device %s (%s), managed by tb-agent %s. Do not edit.", spec.DeviceId, spec.Hostname, d.env.NodeName))
	if d.cfg.Pool != "" {
		f.Set("pool", d.cfg.Pool)
	}
	f.Set("ostype", l.ostype)
	f.Set("machine", "q35")
	f.Set("cpu", d.cfg.CPUType)
	f.Set("sockets", "1")
	f.Set("cores", strconv.Itoa(int(vcpus)))
	f.Set("memory", strconv.FormatInt(mem, 10))
	if lim := cpuLimit(res.GetCpuCapPercent(), d.nodeCores(ctx, node)); lim != "" {
		f.Set("cpulimit", lim)
	}
	f.Set("agent", "enabled=1")
	f.Set("scsihw", "virtio-scsi-single")
	disk := d.cfg.Storage + ":0,import-from=" + base + ",discard=on"
	switch l.diskKey {
	case "scsi0":
		disk += ",ssd=1,iothread=1"
	case "sata0":
		disk += ",ssd=1"
	case "virtio0":
		disk += ",iothread=1"
	}
	f.Set(l.diskKey, disk)
	f.Set("boot", "order="+l.diskKey)
	net := l.netModel + ",bridge=" + d.cfg.Bridge
	if d.firewall() {
		net += ",firewall=1"
	}
	if d.cfg.VLAN > 0 {
		net += ",tag=" + strconv.Itoa(d.cfg.VLAN)
	}
	f.Set("net0", net)
	if seed != "" {
		f.Set("ide2", seed+",media=cdrom")
	}
	if l.efi {
		f.Set("bios", "ovmf")
		f.Set("efidisk0", d.cfg.Storage+":1,efitype=4m,pre-enrolled-keys="+pveBool(l.secure))
	}
	if l.tpm {
		f.Set("tpmstate0", d.cfg.Storage+":1,version=v2.0")
	}
	if spec.GetTemplate().GetFamily() == "linux" {
		f.Set("serial0", "socket")
	}
	return f
}

// cpuLimit converts cpu_cap_percent (share of the whole node) into PVE's
// cpulimit (number of host CPUs' worth of time), "" for no limit.
func cpuLimit(capPct int32, nodeCores float64) string {
	if capPct <= 0 || capPct >= 100 {
		return ""
	}
	return strconv.FormatFloat(max(float64(capPct)*nodeCores/100, 0.01), 'f', 2, 64)
}

// createVM allocates a VMID and creates the VM: POST /nodes/{node}/qemu.
func (d *Driver) createVM(ctx context.Context, node string, form url.Values) (*vmRef, error) {
	d.idMu.Lock()
	defer d.idMu.Unlock()
	list, err := d.resources(ctx, true)
	if err != nil {
		return nil, err
	}
	used := map[int]bool{}
	for _, r := range list {
		if r.VMID > 0 {
			used[r.VMID] = true
		}
	}
	tries := 0
	for id := d.cfg.VMIDMin; id <= d.cfg.VMIDMax && tries < 5; id++ {
		if used[id] {
			continue
		}
		tries++
		form.Set("vmid", strconv.Itoa(id))
		err := d.task(ctx, node, http.MethodPost, "/nodes/"+url.PathEscape(node)+"/qemu", form)
		d.invalidate()
		if err != nil && strings.Contains(strings.ToLower(err.Error()), "already exists") {
			continue // taken meanwhile (another tool)
		}
		if err != nil {
			// A failed create task leaves nothing behind, except when the
			// VM was created and a disk import failed: remove it.
			if vm, ferr := d.findVMID(ctx, node, id); ferr == nil && vm != nil {
				_ = d.destroyVM(context.WithoutCancel(ctx), vm)
			}
			return nil, fmt.Errorf("proxmox: create VM: %w", err)
		}
		return &vmRef{Node: node, VMID: id}, nil
	}
	return nil, fmt.Errorf("proxmox: no free VMID in %d-%d", d.cfg.VMIDMin, d.cfg.VMIDMax)
}

func (d *Driver) findVMID(ctx context.Context, node string, id int) (*vmRef, error) {
	list, err := d.resources(ctx, true)
	if err != nil {
		return nil, err
	}
	for _, r := range list {
		if r.Type == "qemu" && r.VMID == id && r.Node == node && r.hasTag(d.cfg.Tag) {
			return &vmRef{Node: node, VMID: id, res: r}, nil
		}
	}
	return nil, nil
}

// diskSizeGB parses size=NNG/M/T/K from a disk config string.
func diskSizeGB(disk string) float64 {
	for _, kv := range strings.Split(disk, ",") {
		v, ok := strings.CutPrefix(kv, "size=")
		if !ok || v == "" {
			continue
		}
		mult := 1.0 / (1 << 30)
		switch v[len(v)-1] {
		case 'K':
			mult, v = 1.0/(1<<20), v[:len(v)-1]
		case 'M':
			mult, v = 1.0/(1<<10), v[:len(v)-1]
		case 'G':
			mult, v = 1, v[:len(v)-1]
		case 'T':
			mult, v = 1<<10, v[:len(v)-1]
		}
		f, _ := strconv.ParseFloat(v, 64)
		return f * mult
	}
	return 0
}

// growDisk grows a disk to gb (never shrinks): PUT .../resize.
func (d *Driver) growDisk(ctx context.Context, vm *vmRef, key string, gb int64) error {
	c, err := d.vmConfig(ctx, vm)
	if err != nil {
		return err
	}
	if diskSizeGB(cfgString(c, key)) >= float64(gb) {
		return nil
	}
	// Synchronous in older PVE, a task in newer ones.
	var upid string
	if err := d.api.do(ctx, http.MethodPut, vm.path("/resize"), url.Values{"disk": {key}, "size": {strconv.FormatInt(gb, 10) + "G"}}, &upid); err != nil {
		return fmt.Errorf("proxmox: grow disk: %w", err)
	}
	return d.api.waitTask(ctx, vm.Node, upid, nil)
}

// setupFirewall configures the VM firewall:
// PUT .../firewall/options, POST .../firewall/rules.
//
// offline:  outbound policy DROP (DHCP/NDP allowed by the options); replies
//
//	to connections from outside (the agent's forwards) pass, because
//	the PVE firewall is stateful.
//
// offline: policy_out DROP. internet: outbound ACCEPT, but private ranges,
// link-local, deny_nets and (unless allow_ipv6) all IPv6 dropped, except
// DNS and allow_private. DHCP is not the firewall's "dhcp" option (it
// accepts UDP 67/68 to any address, a data channel for an offline guest):
// an explicit rule allows the DHCPv4 client to talk to the broadcast
// address only (rebind/discover; unicast renewals fall back to those).
func (d *Driver) setupFirewall(ctx context.Context, vm *vmRef, policy string) error {
	out := "ACCEPT"
	if policy == driver.PolicyOffline {
		out = "DROP"
	}
	opts := url.Values{"enable": {"1"}, "policy_in": {"ACCEPT"}, "policy_out": {out}, "dhcp": {"0"}, "ndp": {"1"}, "macfilter": {"1"}}
	if err := d.api.do(ctx, http.MethodPut, vm.path("/firewall/options"), opts, nil); err != nil {
		return fmt.Errorf("proxmox: firewall options: %w", err)
	}
	rules := []url.Values{{"type": {"out"}, "action": {"ACCEPT"}, "proto": {"udp"}, "sport": {"68"}, "dport": {"67"}, "dest": {"255.255.255.255"}}}
	if policy != driver.PolicyOffline {
		for _, c := range d.cfg.AllowPrivate {
			rules = append(rules, url.Values{"type": {"out"}, "action": {"ACCEPT"}, "dest": {c}})
		}
		rules = append(rules, url.Values{"type": {"out"}, "action": {"ACCEPT"}, "macro": {"DNS"}})
		deny := append(slices.Clone(privateNets), d.cfg.DenyNets...)
		if !d.cfg.AllowIPv6 {
			deny = append(deny, "::/0")
		}
		for _, c := range deny {
			rules = append(rules, url.Values{"type": {"out"}, "action": {"DROP"}, "dest": {c}})
		}
	}
	for i, r := range rules {
		r.Set("enable", "1")
		r.Set("pos", strconv.Itoa(i))
		r.Set("comment", "tossbox")
		if err := d.api.do(ctx, http.MethodPost, vm.path("/firewall/rules"), r, nil); err != nil {
			return fmt.Errorf("proxmox: firewall rule: %w", err)
		}
	}
	return nil
}

// --- images ------------------------------------------------------------------

// importName is the base image file name in the image storage. The name is
// derived from url and sha256 only, so a moving URL ("latest") stays pinned
// to the first download, exactly like internal/images and the libvirt
// driver's base volumes do; pin a new sha256 (or delete the import volume)
// to refresh.
func importName(img *agentv1.ImageSpec, format string) string {
	h := sha256.Sum256([]byte(img.GetUrl() + "|" + img.GetSha256()))
	return "tb-base-" + hex.EncodeToString(h[:8]) + "." + format
}

// directDownload reports whether PVE can fetch the image itself
// (download-url): plain https qcow2/raw files without archive wrapping.
func directDownload(img *agentv1.ImageSpec) (string, bool) {
	u, err := url.Parse(img.GetUrl())
	if err != nil || u.Scheme != "https" {
		return "", false
	}
	switch ext := strings.ToLower(path.Ext(u.Path)); ext {
	case ".xz", ".gz", ".zip", ".zst", ".bz2", ".tar", ".tgz":
		return "", false
	}
	switch img.GetFormat() {
	case "qcow2", "raw":
		return img.GetFormat(), true
	}
	return "", false
}

// ensureBase makes the base image available as an "import" volume on the
// node and returns its volume id. https images are downloaded by PVE
// (POST /nodes/{node}/storage/{storage}/download-url); everything else is
// fetched by the agent and uploaded (POST .../upload).
func (d *Driver) ensureBase(ctx context.Context, node string, img *agentv1.ImageSpec, report driver.Reporter) (string, error) {
	d.baseMu.Lock()
	defer d.baseMu.Unlock()
	format, direct := directDownload(img)
	if direct {
		name := importName(img, format)
		volid := d.cfg.ImageStorage + ":import/" + name
		if ok, err := d.hasVolume(ctx, node, d.cfg.ImageStorage, "import", volid); err != nil || ok {
			return volid, err
		}
		f := url.Values{"content": {"import"}, "filename": {name}, "url": {img.GetUrl()}, "verify-certificates": {"1"}}
		if img.GetSha256() != "" {
			f.Set("checksum", img.GetSha256())
			f.Set("checksum-algorithm", "sha256")
		} else {
			// PVE can only verify what the template pins; TLS is the only
			// integrity protection then (see docs/drivers/proxmox.md).
			d.log.Warn("image has no sha256: downloaded by PVE without a checksum", "url", img.GetUrl())
		}
		var upid string
		if err := d.api.do(ctx, http.MethodPost, "/nodes/"+url.PathEscape(node)+"/storage/"+url.PathEscape(d.cfg.ImageStorage)+"/download-url", f, &upid); err != nil {
			return "", fmt.Errorf("proxmox: download image: %w", err)
		}
		start := time.Now()
		if err := d.api.waitTask(ctx, node, upid, func() {
			report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, fmt.Sprintf("Proxmox is downloading the image (%ds)", int(time.Since(start).Seconds())))
		}); err != nil {
			return "", err
		}
		return volid, nil
	}
	local, err := d.env.Images.Fetch(ctx, img, func(done, total int64) {
		if total > 0 {
			report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, fmt.Sprintf("Downloading image (%d%%)", done*100/total))
		} else {
			report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, fmt.Sprintf("Downloading image (%d MB)", done>>20))
		}
	})
	if err != nil {
		return "", err
	}
	if fi, err := os.Stat(local); err != nil || fi.IsDir() {
		return "", fmt.Errorf("proxmox: image %s is not a disk image file", img.GetUrl())
	}
	format, err = probeFormat(local)
	if err != nil {
		return "", err
	}
	name := importName(img, format)
	volid := d.cfg.ImageStorage + ":import/" + name
	if ok, err := d.hasVolume(ctx, node, d.cfg.ImageStorage, "import", volid); err != nil || ok {
		return volid, err
	}
	f, err := os.Open(local)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, _ := f.Stat()
	report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Uploading image to Proxmox")
	upid, err := d.api.uploadFile(ctx, node, d.cfg.ImageStorage, "import", name, fi.Size(), f)
	if err == nil {
		err = d.api.waitTask(ctx, node, upid, nil)
	}
	if err != nil {
		return "", fmt.Errorf("proxmox: upload image: %w", err)
	}
	return volid, nil
}

// probeFormat detects qcow2 vs raw.
func probeFormat(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(f, hdr); err == nil && string(hdr[:4]) == "QFI\xfb" && binary.BigEndian.Uint32(hdr[4:]) >= 2 {
		return "qcow2", nil
	}
	return "raw", nil
}

// hasVolume: GET /nodes/{node}/storage/{storage}/content?content=...
func (d *Driver) hasVolume(ctx context.Context, node, storage, content, volid string) (bool, error) {
	var list []struct {
		VolID string `json:"volid"`
	}
	if err := d.api.do(ctx, http.MethodGet, "/nodes/"+url.PathEscape(node)+"/storage/"+url.PathEscape(storage)+"/content", url.Values{"content": {content}}, &list); err != nil {
		return false, err
	}
	for _, v := range list {
		if v.VolID == volid {
			return true, nil
		}
	}
	return false, nil
}

// deleteVolume: DELETE /nodes/{node}/storage/{storage}/content/{volume}
// (missing volumes are fine).
func (d *Driver) deleteVolume(ctx context.Context, node, storage, volid string) error {
	var upid string
	err := d.api.do(ctx, http.MethodDelete, "/nodes/"+url.PathEscape(node)+"/storage/"+url.PathEscape(storage)+"/content/"+url.PathEscape(volid), nil, &upid)
	if err == nil {
		err = d.api.waitTask(ctx, node, upid, nil)
	}
	if err != nil && !notFound(err) {
		return fmt.Errorf("proxmox: delete %s: %w", volid, err)
	}
	return nil
}

// --- destroy / list / status --------------------------------------------------

// Destroy implements driver.Driver.
func (d *Driver) Destroy(ctx context.Context, deviceID string) error {
	vm, err := d.find(ctx, deviceID, true)
	if err != nil {
		return err
	}
	if vm != nil {
		if err := d.destroyVM(ctx, vm); err != nil {
			return err
		}
	}
	for _, node := range d.cfg.Nodes {
		// Per node (local image storage) or once (shared): best effort,
		// an unreachable node must not block the destroy.
		if err := d.deleteVolume(ctx, node, d.cfg.ImageStorage, d.seedVolume(deviceID)); err != nil {
			d.log.Warn("delete seed ISO", "device", deviceID, "node", node, "err", err)
		}
	}
	d.env.Licenses.Release(deviceID)
	return nil
}

// destroyVM powers off and deletes a VM with all its disks:
// DELETE /nodes/{node}/qemu/{vmid}?purge=1&destroy-unreferenced-disks=1.
func (d *Driver) destroyVM(ctx context.Context, vm *vmRef) error {
	st, err := d.vmStatus(ctx, vm)
	if err != nil {
		if notFound(err) {
			return nil
		}
		return err
	}
	if st.Status != "stopped" {
		if err := d.stop(ctx, vm); err != nil && !notFound(err) {
			return fmt.Errorf("proxmox: power off: %w", err)
		}
	}
	err = d.task(ctx, vm.Node, http.MethodDelete, vm.path(""), url.Values{"purge": {"1"}, "destroy-unreferenced-disks": {"1"}})
	d.invalidate()
	if err != nil && !notFound(err) {
		return fmt.Errorf("proxmox: delete VM %d: %w", vm.VMID, err)
	}
	return nil
}

// List implements driver.Driver.
func (d *Driver) List(ctx context.Context) ([]*agentv1.DeviceStatus, error) {
	list, err := d.resources(ctx, true)
	if err != nil {
		return nil, err
	}
	var out []*agentv1.DeviceStatus
	for _, r := range list {
		id, ok := d.ours(r)
		if !ok {
			continue
		}
		if st, err := d.status(ctx, &vmRef{Node: r.Node, VMID: r.VMID, res: r}, id); err == nil {
			out = append(out, st)
		}
	}
	return out, nil
}

// Status implements driver.Driver.
func (d *Driver) Status(ctx context.Context, deviceID string) (*agentv1.DeviceStatus, error) {
	vm, err := d.find(ctx, deviceID, false)
	if err != nil {
		return nil, err
	}
	if vm == nil {
		return &agentv1.DeviceStatus{DeviceId: deviceID, State: agentv1.DeviceState_DEVICE_STATE_DESTROYED, UpdatedUnix: time.Now().Unix()}, nil
	}
	st, err := d.status(ctx, vm, deviceID)
	if err != nil && notFound(err) {
		d.invalidate() // deleted or migrated meanwhile
		return d.Status(ctx, deviceID)
	}
	return st, err
}

func (d *Driver) status(ctx context.Context, vm *vmRef, deviceID string) (*agentv1.DeviceStatus, error) {
	st, err := d.vmStatus(ctx, vm)
	if err != nil {
		return nil, err
	}
	s := &agentv1.DeviceStatus{DeviceId: deviceID, UpdatedUnix: time.Now().Unix()}
	switch {
	case vm.res.hasTag(provisioningTag) || st.Lock == "create":
		s.State = agentv1.DeviceState_DEVICE_STATE_PROVISIONING
	case st.Status == "running" && st.QMPStatus == "paused" && st.Lock == "":
		s.State, s.Message = agentv1.DeviceState_DEVICE_STATE_STOPPED, "paused"
	case st.Status == "running":
		s.State = agentv1.DeviceState_DEVICE_STATE_RUNNING
	case st.Status == "stopped":
		s.State = agentv1.DeviceState_DEVICE_STATE_STOPPED
	default:
		s.State = agentv1.DeviceState_DEVICE_STATE_PENDING
	}
	if st.Lock != "" && s.Message == "" {
		s.Message = "locked: " + st.Lock
	}
	if s.State == agentv1.DeviceState_DEVICE_STATE_RUNNING {
		s.InternalIp = d.guestIP(ctx, vm)
		s.MemoryUsedMb = st.Mem >> 20
		cpus := st.CPUs
		if cpus <= 0 {
			cpus = 1
		}
		s.CpuUsedPercent = float64(int(min(st.CPU*cpus/d.nodeCores(ctx, vm.Node)*100, 100)*10+0.5)) / 10
	}
	return s, nil
}

// guestIP asks the QEMU guest agent for the first global IPv4 address:
// GET /nodes/{node}/qemu/{vmid}/agent/network-get-interfaces.
func (d *Driver) guestIP(ctx context.Context, vm *vmRef) string {
	var r struct {
		Result []struct {
			Name  string `json:"name"`
			Addrs []struct {
				Type string `json:"ip-address-type"`
				Addr string `json:"ip-address"`
			} `json:"ip-addresses"`
		} `json:"result"`
	}
	if err := d.api.do(ctx, http.MethodGet, vm.path("/agent/network-get-interfaces"), nil, &r); err != nil {
		return "" // agent not (yet) running
	}
	for _, ifc := range r.Result {
		if ifc.Name == "lo" || strings.HasPrefix(strings.ToLower(ifc.Name), "loopback") {
			continue
		}
		for _, a := range ifc.Addrs {
			ip := net.ParseIP(a.Addr)
			if a.Type == "ipv4" && ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				return ip.String()
			}
		}
	}
	return ""
}

// --- password ------------------------------------------------------------------

var _ driver.PasswordSetter = (*Driver)(nil)

// SetPassword implements driver.PasswordSetter through the guest agent:
// POST /nodes/{node}/qemu/{vmid}/agent/set-user-password.
func (d *Driver) SetPassword(ctx context.Context, spec *agentv1.DeviceSpec) error {
	user, password := driver.Credentials(spec)
	if tu := spec.GetTemplate().GetDefaultUser(); tu != "" {
		user = tu
	}
	if password == "" {
		return errors.New("proxmox: the device spec has no password")
	}
	if spec.GetTemplate().GetGuestProfile() == "none" || user == "" {
		return nil
	}
	vm, err := d.find(ctx, spec.DeviceId, true)
	if err != nil {
		return err
	}
	if vm == nil {
		return errors.New("proxmox: VM not found")
	}
	if err := d.api.do(ctx, http.MethodPost, vm.path("/agent/set-user-password"), url.Values{"username": {user}, "password": {password}, "crypted": {"0"}}, nil); err != nil {
		return fmt.Errorf("proxmox: set password of %s through the guest agent: %w", user, err)
	}
	// Keep PVE's cloud-init drive (cloud_init: pve) in sync.
	if c, err := d.vmConfig(ctx, vm); err == nil && cfgString(c, "cipassword") != "" {
		_ = d.api.do(ctx, http.MethodPut, vm.path("/config"), url.Values{"cipassword": {password}}, nil)
	}
	return nil
}
