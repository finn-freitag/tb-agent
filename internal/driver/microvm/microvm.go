//go:build linux

// Package microvm implements the "microvm" driver: Linux guests as
// microVMs on Firecracker or Cloud Hypervisor (KVM, one VMM process per
// device, boots in well under a second to a few seconds), aimed at
// throwaway CI shells.
//
// Device layout (<data_dir>/devices/<id>/): disk.raw (per-device raw disk,
// sparse or reflinked copy of the image), seed.img (cloud-init NoCloud
// seed), state.json (driver state), vmm.pid / vmm.sock / vmm.log (VMM
// process; the log holds the guest's serial console).
//
// Networking: one TAP per device with a routed /30, nftables NAT and
// policy rules; see net.go and docs/drivers/microvm.md.
package microvm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"gopkg.in/yaml.v3"

	"github.com/finn-freitag/tb-agent/internal/cloudinit"
	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/hostinfo"
)

const name = "microvm"

// Driver is the microvm driver.
type Driver struct {
	cfg    Config
	env    driver.Env
	log    *slog.Logger
	subnet netip.Prefix
	net    *hostNet
	run    runFunc
	cpu    driver.CPUMeter

	mu       sync.Mutex
	messages map[string]string // provisioning / last start message per device
	creating map[string]bool
	reserved map[int]string // network slots of devices being created
	locks    map[string]*sync.Mutex
}

func init() {
	driver.Register(name, func(env driver.Env, node *yaml.Node) (driver.Driver, error) {
		var cfg Config
		if err := driver.DecodeConfig(node, &cfg); err != nil {
			return nil, fmt.Errorf("microvm config: %w", err)
		}
		return New(env, cfg)
	})
}

// New creates the driver.
func New(env driver.Env, cfg Config) (*Driver, error) {
	if err := cfg.defaults(env); err != nil {
		return nil, err
	}
	subnet := netip.MustParsePrefix(cfg.Subnet).Masked()
	log := env.Log
	if log == nil {
		log = slog.Default()
	}
	d := &Driver{
		cfg: cfg, env: env, log: log.With("driver", name), subnet: subnet, run: execRun,
		messages: map[string]string{}, creating: map[string]bool{}, reserved: map[int]string{}, locks: map[string]*sync.Mutex{},
	}
	d.net = &hostNet{subnet: subnet, dockerUser: cfg.dockerUser(), run: execRun}
	if err := os.MkdirAll(cfg.StorageDir, 0o750); err != nil {
		return nil, fmt.Errorf("microvm: storage dir: %w", err)
	}
	go d.watchFirewall()
	return d, nil
}

// Name implements driver.Driver.
func (d *Driver) Name() string { return name }

// backends lists the backends whose binary is installed.
func (d *Driver) backends() []string {
	var out []string
	for _, b := range []string{Firecracker, CloudHypervisor} {
		if _, err := lookPath(d.cfg.binary(b)); err == nil {
			out = append(out, b)
		}
	}
	return out
}

// Capabilities implements driver.Driver.
func (d *Driver) Capabilities(ctx context.Context) *agentv1.DriverCapabilities {
	caps := &agentv1.DriverCapabilities{
		Name:            name,
		Families:        []string{"linux"},
		Services:        []string{"ssh", "http", "https"},
		Backends:        d.backends(),
		Healthy:         true,
		NetworkPolicies: []string{driver.PolicyInternet, driver.PolicyOffline},
		Backups:         true,
		BackupArtifacts: true,
		ImageCapture:    true,
		Resize:          d.ResizeCapabilities(),
	}
	var problems []string
	if _, err := os.Stat(d.cfg.KVMDevice); err != nil {
		problems = append(problems, "KVM not available: "+err.Error())
	}
	if len(caps.Backends) == 0 {
		problems = append(problems, "neither "+d.cfg.Firecracker+" nor "+d.cfg.CloudHypervisor+" is installed")
	}
	for _, tool := range []string{"ip", "nft"} {
		if _, err := lookPath(tool); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if os.Geteuid() != 0 {
		problems = append(problems, "the agent must run as root (TAP devices, nftables, cgroups)")
	}
	if len(problems) > 0 {
		caps.Healthy = false
		caps.Message = strings.Join(problems, "; ")
	}
	return caps
}

func (d *Driver) setMessage(id, msg string) {
	d.mu.Lock()
	d.messages[id] = msg
	d.mu.Unlock()
}

func (d *Driver) message(id string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.messages[id]
}

// keyLock serializes work on one key (a cached base image).
func (d *Driver) keyLock(key string) func() {
	d.mu.Lock()
	l, ok := d.locks[key]
	if !ok {
		l = &sync.Mutex{}
		d.locks[key] = l
	}
	d.mu.Unlock()
	l.Lock()
	return l.Unlock
}

// backendFor resolves the backend of a new device: spec params, template
// params, node default, first installed backend.
func (d *Driver) resolveBackend(params map[string]string) (string, error) {
	b := params["microvm.backend"]
	if b == "" {
		b = d.cfg.Backend
	}
	avail := d.backends()
	if b == "" {
		if len(avail) == 0 {
			return "", errors.New("microvm: no VMM installed (firecracker or cloud-hypervisor)")
		}
		return avail[0], nil
	}
	if b != Firecracker && b != CloudHypervisor {
		return "", fmt.Errorf("microvm: unknown backend %q (use %s or %s)", b, Firecracker, CloudHypervisor)
	}
	if _, err := lookPath(d.cfg.binary(b)); err != nil {
		return "", fmt.Errorf("microvm: backend %s is not installed: %w", b, err)
	}
	return b, nil
}

// bootPlan is what a device boots with.
type bootPlan struct {
	Boot     string
	Root     string
	Seed     string
	Kernel   string // local path
	Firmware string // local path
	Extra    string // extra kernel arguments
}

// planBoot decides boot mode, root device and seed format from the params
// and node config (pure; the files are fetched by fetchBoot).
func (d *Driver) planBoot(backend string, params map[string]string) (*bootPlan, error) {
	p := &bootPlan{Root: params["microvm.root"], Extra: params["microvm.cmdline"]}
	if p.Root == "" {
		p.Root = "/dev/vda1"
	}
	hasKernel := params["microvm.kernel"] != "" || d.cfg.Kernel != ""
	hasFirmware := params["microvm.firmware"] != "" || d.cfg.Firmware != ""
	p.Boot = params["microvm.boot"]
	switch {
	case backend == Firecracker:
		if p.Boot != "" && p.Boot != bootKernel {
			return nil, errors.New("microvm: firecracker only boots kernels (microvm.boot: kernel)")
		}
		p.Boot = bootKernel
	case p.Boot == "" && hasFirmware:
		p.Boot = bootFirmware
	case p.Boot == "" && hasKernel:
		p.Boot = bootKernel
	case p.Boot != bootKernel && p.Boot != bootFirmware:
		return nil, errors.New("microvm: cloud-hypervisor needs a firmware or a kernel (params microvm.firmware / microvm.kernel, or node config firmware / kernel)")
	}
	if p.Boot == bootKernel && !hasKernel {
		return nil, errors.New("microvm: no kernel (template param microvm.kernel or node config kernel)")
	}
	if p.Boot == bootFirmware && !hasFirmware {
		return nil, errors.New("microvm: no firmware (template param microvm.firmware or node config firmware)")
	}
	p.Seed = params["microvm.seed"]
	switch p.Seed {
	case "":
		// Stock microvm kernels lack iso9660 and vfat, the two filesystems
		// cloud-init accepts for NoCloud seed disks.
		if p.Boot == bootKernel {
			p.Seed = seedInject
		} else {
			p.Seed = seedISO
		}
	case seedISO, seedInject:
	default:
		return nil, fmt.Errorf("microvm: unknown seed format %q (inject or iso)", p.Seed)
	}
	return p, nil
}

// fetchBoot resolves the kernel / firmware files of a plan.
func (d *Driver) fetchBoot(ctx context.Context, p *bootPlan, params map[string]string) error {
	get := func(ref, sum, fallback string) (string, error) {
		if ref == "" {
			return fallback, nil
		}
		if filepath.IsAbs(ref) {
			return ref, nil
		}
		return d.env.Images.Fetch(ctx, &agentv1.ImageSpec{Url: ref, Sha256: sum, Format: "raw"}, nil)
	}
	var err error
	switch p.Boot {
	case bootKernel:
		p.Kernel, err = get(params["microvm.kernel"], params["microvm.kernel_sha256"], d.cfg.Kernel)
	case bootFirmware:
		p.Firmware, err = get(params["microvm.firmware"], params["microvm.firmware_sha256"], d.cfg.Firmware)
	}
	if err != nil {
		return fmt.Errorf("microvm: fetch boot file: %w", err)
	}
	return nil
}

// Ensure implements driver.Driver.
func (d *Driver) Ensure(ctx context.Context, spec *agentv1.DeviceSpec, report driver.Reporter) error {
	id := spec.DeviceId
	st, err := d.load(id)
	if errors.Is(err, errNoDevice) {
		_ = os.RemoveAll(d.deviceDir(id)) // leftover of an interrupted create
		if st, err = d.create(ctx, spec, report); err != nil {
			d.setMessage(id, err.Error())
			return err
		}
	} else if err != nil {
		return err
	}
	policy, err := driver.NetworkPolicy(spec)
	if err != nil {
		return err
	}
	dir := d.deviceDir(id)
	pid := readPid(dir)
	switch spec.Power {
	case agentv1.PowerState_POWER_STATE_STOPPED:
		if pid != 0 {
			report(agentv1.DeviceState_DEVICE_STATE_STOPPING, "Shutting down")
			return d.stop(ctx, st, true)
		}
	default:
		if pid == 0 {
			report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Booting")
			if err := d.start(ctx, spec, st, policy == driver.PolicyOffline); err != nil {
				d.setMessage(id, err.Error())
				return err
			}
			d.setMessage(id, "")
		} else if st.Offline != (policy == driver.PolicyOffline) {
			return d.applyPolicy(ctx, st, policy == driver.PolicyOffline)
		}
	}
	return nil
}

// applyPolicy switches a running device's network policy.
func (d *Driver) applyPolicy(ctx context.Context, st *state, offline bool) error {
	if err := d.net.setOffline(ctx, st.Tap, offline); err != nil {
		return err
	}
	st.Offline = offline
	return d.save(st)
}

// create provisions a new device from the spec's template image.
func (d *Driver) create(ctx context.Context, spec *agentv1.DeviceSpec, report driver.Reporter) (*state, error) {
	id := spec.DeviceId
	tpl := spec.GetTemplate()
	if tpl == nil || tpl.GetImage().GetUrl() == "" {
		return nil, errors.New("microvm: spec has no template image")
	}
	if tpl.GetFamily() != "" && tpl.GetFamily() != "linux" {
		return nil, fmt.Errorf("microvm: only Linux guests are supported, not %q", tpl.GetFamily())
	}
	profile := tpl.GetGuestProfile()
	if profile != "cloud-init" && profile != "" {
		return nil, fmt.Errorf("microvm: guest profile %q is not supported (needs cloud-init)", profile)
	}
	policy, err := driver.NetworkPolicy(spec)
	if err != nil {
		return nil, err
	}
	params := mergedParams(tpl.GetParams(), spec.GetParams())
	backend, err := d.resolveBackend(params)
	if err != nil {
		return nil, err
	}
	plan, err := d.planBoot(backend, params)
	if err != nil {
		return nil, err
	}

	d.mu.Lock()
	d.creating[id] = true
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		delete(d.creating, id)
		d.mu.Unlock()
	}()
	prog := func(msg string) {
		d.setMessage(id, msg)
		report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, msg)
	}

	prog("Fetching image")
	local, err := d.env.Images.Fetch(ctx, tpl.GetImage(), func(done, total int64) {
		if total > 0 {
			prog(fmt.Sprintf("Downloading image (%d%%)", done*100/total))
		} else {
			prog(fmt.Sprintf("Downloading image (%d MB)", done>>20))
		}
	})
	if err != nil {
		return nil, err
	}
	if err := d.fetchBoot(ctx, plan, params); err != nil {
		return nil, err
	}

	st, release, err := d.newState(id, backend, plan, spec)
	if err != nil {
		return nil, err
	}
	defer release()
	st.Offline = policy == driver.PolicyOffline
	dir := d.deviceDir(id)
	fail := func(err error) (*state, error) {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	disk := filepath.Join(dir, diskName)
	if err := d.copyDisk(ctx, local, disk, prog); err != nil {
		return fail(err)
	}
	if err := growDisk(disk, spec.GetResources().GetStorageGb()); err != nil {
		return fail(err)
	}
	prog("Creating seed")
	_, password := driver.Credentials(spec)
	seed, err := seedFiles(cloudinit.Params{
		InstanceID: id, Hostname: spec.Hostname, User: tpl.GetDefaultUser(), Password: password,
		SSHKeys: spec.GetSshAuthorizedKeys(), NoGuestAgent: true,
	}.WithTemplate(tpl.GetParams()), profile, d.netConfig(st))
	if err != nil {
		return fail(err)
	}
	if err := d.installSeed(ctx, st, seed); err != nil {
		return fail(err)
	}
	if err := d.save(st); err != nil {
		return fail(err)
	}
	d.log.Info("device created", "device", id, "backend", backend, "boot", st.Boot, "ip", st.Guest)
	return st, nil
}

// newState allocates the network slot and fills the device state. release
// frees the slot reservation (call once the state is saved or on failure).
func (d *Driver) newState(id, backend string, plan *bootPlan, spec *agentv1.DeviceSpec) (*state, func(), error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	used := map[int]bool{}
	for _, s := range d.loadAll() {
		used[s.Slot] = true
	}
	for slot := range d.reserved {
		used[slot] = true
	}
	slot, err := freeSlot(d.subnet, used)
	if err != nil {
		return nil, nil, err
	}
	host, guest, err := netAddrs(d.subnet, slot)
	if err != nil {
		return nil, nil, err
	}
	d.reserved[slot] = id
	res := spec.GetResources()
	st := &state{
		ID: id, Backend: backend, Boot: plan.Boot, Root: plan.Root, Seed: plan.Seed,
		Slot: slot, MAC: macFor(id), Tap: tapName(slot), Host: host.String(), Guest: guest.String(),
		VCPUs: max(res.GetVcpus(), 1), RAMMB: max(res.GetRamMb(), 128), CPUCap: res.GetCpuCapPercent(),
		Hostname: spec.GetHostname(),
	}
	return st, func() {
		d.mu.Lock()
		delete(d.reserved, slot)
		d.mu.Unlock()
	}, nil
}

func (d *Driver) netConfig(st *state) []byte {
	return networkConfig(st.MAC, netip.MustParseAddr(st.Guest), netip.MustParseAddr(st.Host), d.cfg.DNS)
}

// start boots the device's VMM.
func (d *Driver) start(ctx context.Context, spec *agentv1.DeviceSpec, st *state, offline bool) error {
	dir := d.deviceDir(st.ID)
	params := mergedParams(spec.GetTemplate().GetParams(), spec.GetParams())
	// The disk dictates how it boots; only the files come from the template.
	plan := &bootPlan{Boot: st.Boot, Root: st.Root, Seed: st.Seed, Extra: params["microvm.cmdline"]}
	if err := d.fetchBoot(ctx, plan, params); err != nil {
		return err
	}
	be := backendFor(st.Backend)
	bin, err := lookPath(d.cfg.binary(st.Backend))
	if err != nil {
		return fmt.Errorf("microvm: %s: %w", st.Backend, err)
	}
	d.adoptTaps()
	if _, err := d.net.ensureFirewall(ctx); err != nil {
		return err
	}
	host, guest := netip.MustParseAddr(st.Host), netip.MustParseAddr(st.Guest)
	if err := d.net.createTap(ctx, st.Tap, host, guest); err != nil {
		return fmt.Errorf("microvm: tap: %w", err)
	}
	if err := d.net.setOffline(ctx, st.Tap, offline); err != nil {
		d.net.deleteTap(ctx, st.Tap)
		return fmt.Errorf("microvm: network policy: %w", err)
	}
	st.Offline = offline
	_ = d.save(st)

	l := launch{
		ID: st.ID, Dir: dir, Sock: sockFile(dir), VCPUs: int(st.VCPUs), RAMMB: st.RAMMB,
		Disk: filepath.Join(dir, diskName), Tap: st.Tap, MAC: st.MAC,
		Console: filepath.Join(dir, "console.log"),
	}
	if st.Seed == seedISO {
		l.Seed = filepath.Join(dir, seedName)
	}
	if plan.Boot == bootKernel {
		l.Kernel, l.Cmdline = plan.Kernel, cmdline(st.Backend, st.Root, plan.Extra)
	} else {
		l.Firmware = plan.Firmware
	}
	args, err := be.prepare(l)
	if err != nil {
		d.net.deleteTap(ctx, st.Tap)
		return err
	}
	pid, err := spawn(bin, args, dir)
	if err != nil {
		d.net.deleteTap(ctx, st.Tap)
		return fmt.Errorf("microvm: start %s: %w", st.Backend, err)
	}
	if err := waitAPI(ctx, be, dir, pid, 15*time.Second); err != nil {
		killVMM(context.WithoutCancel(ctx), dir, pid)
		d.net.deleteTap(ctx, st.Tap)
		return fmt.Errorf("microvm: %s: %w", st.Backend, err)
	}
	if err := applyCgroup(d.cfg.CgroupRoot, st.ID, pid, st.CPUCap, int(hostinfo.Cores())); err != nil {
		d.log.Warn("CPU cap not applied", "device", st.ID, "err", err)
		d.setMessage(st.ID, "CPU cap not applied: "+err.Error())
	}
	d.log.Info("device started", "device", st.ID, "backend", st.Backend, "pid", pid)
	return nil
}

// adoptTaps registers the TAPs of running devices with the firewall (after an
// agent restart the VMMs and their TAPs are still there) so that recreating
// or repairing the ruleset keeps their sets.
func (d *Driver) adoptTaps() {
	for _, s := range d.loadAll() {
		if g, err := netip.ParseAddr(s.Guest); err == nil && readPid(d.deviceDir(s.ID)) != 0 {
			d.net.track(s.Tap, g, s.Offline)
		}
	}
}

// firewallInterval is how often the ruleset is verified while devices run.
const firewallInterval = 5 * time.Second

// watchFirewall recreates the ruleset if something removed or changed it
// (rules or set elements) while devices run.
func (d *Driver) watchFirewall() {
	for range time.Tick(firewallInterval) {
		running := false
		for _, s := range d.loadAll() {
			if readPid(d.deviceDir(s.ID)) != 0 {
				running = true
				break
			}
		}
		if !running {
			continue
		}
		d.adoptTaps()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		known := d.net.baselined()
		if created, err := d.net.ensureFirewall(ctx); err != nil {
			d.log.Warn("firewall check failed", "err", err)
		} else if created && known {
			d.log.Warn("firewall rules were missing or changed, recreated")
		} else if created {
			d.log.Info("firewall rules installed again (first check of this agent run)")
		}
		cancel()
	}
}

// stop shuts the guest down (graceful: ask it to power off and wait for the
// stop timeout) and kills the VMM, then removes the TAP and the cgroup.
func (d *Driver) stop(ctx context.Context, st *state, graceful bool) error {
	dir := d.deviceDir(st.ID)
	if pid := readPid(dir); pid != 0 {
		if graceful {
			be := backendFor(st.Backend)
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_ = be.powerOff(cctx, sockFile(dir))
			cancel()
			waitExit(ctx, dir, pid, d.cfg.StopTimeout)
		}
		killVMM(context.WithoutCancel(ctx), dir, pid)
	}
	d.net.deleteTap(context.WithoutCancel(ctx), st.Tap)
	removeCgroup(d.cfg.CgroupRoot, st.ID)
	d.cpu.Forget(st.ID)
	_ = os.Remove(pidFile(dir))
	_ = os.Remove(sockFile(dir))
	return nil
}

// Destroy implements driver.Driver.
func (d *Driver) Destroy(ctx context.Context, id string) error {
	st, err := d.load(id)
	switch {
	case errors.Is(err, errNoDevice):
		_ = os.RemoveAll(d.deviceDir(id))
		return nil
	case err != nil:
		return err
	}
	if err := d.stop(ctx, st, false); err != nil {
		return err
	}
	if err := os.RemoveAll(d.deviceDir(id)); err != nil {
		return err
	}
	d.mu.Lock()
	delete(d.messages, id)
	d.mu.Unlock()
	return nil
}

// List implements driver.Driver.
func (d *Driver) List(ctx context.Context) ([]*agentv1.DeviceStatus, error) {
	var out []*agentv1.DeviceStatus
	for _, st := range d.loadAll() {
		out = append(out, d.status(st))
	}
	return out, nil
}

// Status implements driver.Driver.
func (d *Driver) Status(ctx context.Context, id string) (*agentv1.DeviceStatus, error) {
	st, err := d.load(id)
	if errors.Is(err, errNoDevice) {
		s := &agentv1.DeviceStatus{DeviceId: id, State: agentv1.DeviceState_DEVICE_STATE_DESTROYED, UpdatedUnix: time.Now().Unix()}
		d.mu.Lock()
		creating := d.creating[id]
		d.mu.Unlock()
		if creating {
			s.State, s.Message = agentv1.DeviceState_DEVICE_STATE_PROVISIONING, d.message(id)
		}
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	return d.status(st), nil
}

func (d *Driver) status(st *state) *agentv1.DeviceStatus {
	dir := d.deviceDir(st.ID)
	s := &agentv1.DeviceStatus{DeviceId: st.ID, UpdatedUnix: time.Now().Unix(), Message: d.message(st.ID)}
	alloc, _ := diskSizes(filepath.Join(dir, diskName))
	s.StorageUsedMb = alloc >> 20
	if pid := readPid(dir); pid != 0 {
		s.State = agentv1.DeviceState_DEVICE_STATE_RUNNING
		s.InternalIp = st.Guest
		s.MemoryUsedMb = procRSSMB(pid)
		if t, ok := procTimes(pid); ok {
			s.CpuUsedPercent = d.cpu.Percent(st.ID, t, driver.WallTotal(int(hostinfo.Cores())))
		}
	} else {
		s.State = agentv1.DeviceState_DEVICE_STATE_STOPPED
		d.cpu.Forget(st.ID)
	}
	return s
}
