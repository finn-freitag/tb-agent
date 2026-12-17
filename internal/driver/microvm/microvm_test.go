//go:build linux

package microvm

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/cloudinit"
	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/qimg"
)

func testDriver(t *testing.T, cfg Config) *Driver {
	t.Helper()
	d, err := New(driver.Env{DataDir: t.TempDir()}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestConfigDefaultsAndValidation(t *testing.T) {
	var c Config
	if err := c.defaults(driver.Env{DataDir: "/data"}); err != nil {
		t.Fatal(err)
	}
	if c.Subnet != "10.77.0.0/16" || c.StorageDir != "/data/devices" || c.StopTimeout == 0 || !c.dockerUser() {
		t.Fatalf("defaults: %+v", c)
	}
	for _, bad := range []Config{{Backend: "qemu"}, {Subnet: "10.0.0.0/28"}, {Subnet: "fd00::/64"}, {DNS: []string{"not-an-ip"}}} {
		if err := bad.defaults(driver.Env{DataDir: "/data"}); err == nil {
			t.Errorf("config %+v accepted", bad)
		}
	}
}

func TestNetAddrsAndSlots(t *testing.T) {
	sn := netip.MustParsePrefix("10.77.0.0/16")
	h, g, err := netAddrs(sn, 0)
	if err != nil || h.String() != "10.77.0.1" || g.String() != "10.77.0.2" {
		t.Fatalf("slot 0: %v %v %v", h, g, err)
	}
	h, g, _ = netAddrs(sn, 65)
	if h.String() != "10.77.1.5" || g.String() != "10.77.1.6" {
		t.Fatalf("slot 65: %v %v", h, g)
	}
	if slotCount(sn) != 16384 {
		t.Fatalf("slots %d", slotCount(sn))
	}
	if _, _, err := netAddrs(sn, 16384); err == nil {
		t.Fatal("slot out of range accepted")
	}
	// A subnet that isn't network-aligned is masked.
	if h, _, _ := netAddrs(netip.MustParsePrefix("10.77.5.9/24"), 1); h.String() != "10.77.5.5" {
		t.Fatalf("unaligned: %v", h)
	}
	if s, err := freeSlot(sn, map[int]bool{0: true, 1: true, 3: true}); err != nil || s != 2 {
		t.Fatalf("freeSlot %d %v", s, err)
	}
	small := netip.MustParsePrefix("10.0.0.0/29") // two /30 networks
	if _, err := freeSlot(small, map[int]bool{0: true, 1: true}); err == nil {
		t.Fatal("exhausted subnet accepted")
	}
	if tapName(12) != "tbm12" || len(tapName(16383)) > 15 {
		t.Fatalf("tap names: %s", tapName(16383))
	}
}

func TestMAC(t *testing.T) {
	a, b := macFor("dev-a"), macFor("dev-b")
	if a == b || a != macFor("dev-a") {
		t.Fatalf("mac %s %s", a, b)
	}
	hw := strings.Split(a, ":")
	if len(hw) != 6 || hw[0] != "06" { // locally administered, unicast
		t.Fatalf("mac %s", a)
	}
}

func TestFirewallRules(t *testing.T) {
	taps := map[string]tapInfo{"tbm0": {Guest: netip.MustParseAddr("10.77.0.2")}, "tbm1": {Guest: netip.MustParseAddr("10.77.0.6"), Offline: true}}
	r := firewallRules(netip.MustParsePrefix("10.77.0.0/16"), taps)
	for _, want := range []string{
		"delete table inet tossbox_microvm", `set offline { type ifname; elements = { "tbm1" }; }`,
		`set guests { type ifname . ipv4_addr; elements = { "tbm0" . 10.77.0.2, "tbm1" . 10.77.0.6 }; }`,
		`iifname "tbm*" ct state established,related accept`, `iifname "tbm*" drop`,
		`iifname "tbm*" meta nfproto != ipv4 drop`, `iifname "tbm*" iifname . ip saddr != @guests drop`,
		`oifname "tbm*" drop`, "iifname @offline drop", `iifname "tbm*" accept`, "ip daddr { 0.0.0.0/8, 10.0.0.0/8", "192.168.0.0/16",
		`ip saddr 10.77.0.0/16 oifname != "tbm*" masquerade`,
	} {
		if !strings.Contains(r, want) {
			t.Errorf("ruleset lacks %q:\n%s", want, r)
		}
	}
	// The ruleset must parse (checked by nft itself when available).
	if nft, err := lookPath("nft"); err == nil && os.Geteuid() == 0 {
		cmd := exec.Command(nft, "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(r)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft rejects the ruleset: %v\n%s", err, out)
		}
	}
}

// recorder is a runFunc that records commands.
type recorder struct {
	mu   sync.Mutex
	cmds []string
	fail map[string]bool // command prefix -> fail
	out  map[string]string
}

func (r *recorder) run(_ context.Context, stdin, name string, args ...string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := name + " " + strings.Join(args, " ")
	r.cmds = append(r.cmds, c)
	for p := range r.fail {
		if strings.HasPrefix(c, p) {
			return "", fmt.Errorf("fake failure: %s", c)
		}
	}
	for p, o := range r.out {
		if strings.HasPrefix(c, p) {
			return o, nil
		}
	}
	return "", nil
}

func (r *recorder) has(prefix string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.cmds {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func TestHostNetCommands(t *testing.T) {
	rec := &recorder{}
	n := &hostNet{subnet: netip.MustParsePrefix("10.77.0.0/16"), run: rec.run}
	if err := n.createTap(context.Background(), "tbm3", netip.MustParseAddr("10.77.0.13"), netip.MustParseAddr("10.77.0.14")); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ip tuntap add dev tbm3 mode tap", "ip addr add 10.77.0.13/30 dev tbm3", "ip link set tbm3 up", "nft add element inet tossbox_microvm guests { tbm3 . 10.77.0.14 }"} {
		if !rec.has(want) {
			t.Errorf("missing %q in %v", want, rec.cmds)
		}
	}
	if err := n.setOffline(context.Background(), "tbm3", true); err != nil || !rec.has("nft add element inet tossbox_microvm offline { tbm3 }") {
		t.Fatalf("offline: %v %v", err, rec.cmds)
	}
	if err := n.setOffline(context.Background(), "tbm3", false); err != nil || !rec.has("nft delete element inet tossbox_microvm offline { tbm3 }") {
		t.Fatalf("online: %v %v", err, rec.cmds)
	}
	// A failing tap setup removes the half-created interface.
	rec = &recorder{fail: map[string]bool{"ip addr add": true}}
	n.run = rec.run
	if err := n.createTap(context.Background(), "tbm4", netip.MustParseAddr("10.77.0.17"), netip.MustParseAddr("10.77.0.18")); err == nil {
		t.Fatal("expected error")
	}
	if !strings.HasPrefix(rec.cmds[len(rec.cmds)-1], "ip link del tbm4") {
		t.Fatalf("no cleanup: %v", rec.cmds)
	}
	// Docker's forward chain is opened only if DOCKER-USER exists.
	rec = &recorder{fail: map[string]bool{"iptables -w -S DOCKER-USER": true}}
	n.run = rec.run
	n.dockerChain(context.Background())
	if rec.has("iptables -w -I") {
		t.Fatalf("rules inserted without DOCKER-USER: %v", rec.cmds)
	}
	rec = &recorder{fail: map[string]bool{"iptables -w -C": true}}
	n.run = rec.run
	n.dockerChain(context.Background())
	if !rec.has("iptables -w -I DOCKER-USER -i tbm+ -j ACCEPT") {
		t.Fatalf("no DOCKER-USER rule: %v", rec.cmds)
	}
}

func TestNetworkConfig(t *testing.T) {
	nc := networkConfig("06:aa:bb:cc:dd:ee", netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.1"), []string{"1.1.1.1"})
	var v struct {
		Version   int
		Ethernets map[string]struct {
			Match     map[string]string
			Addresses []string
			Routes    []map[string]string
			DHCP4     bool
		}
	}
	if err := yamlUnmarshal(nc, &v); err != nil {
		t.Fatal(err)
	}
	e := v.Ethernets["nic0"]
	if v.Version != 2 || e.Match["macaddress"] != "06:aa:bb:cc:dd:ee" || e.Addresses[0] != "10.77.0.2/30" || e.Routes[0]["via"] != "10.77.0.1" || e.DHCP4 {
		t.Fatalf("network config: %s", nc)
	}
}

func TestResolveBackendAndBootPlan(t *testing.T) {
	d := testDriver(t, Config{Kernel: "/k/vmlinux"})
	// Firecracker: always a kernel; seed injected.
	p, err := d.planBoot(Firecracker, map[string]string{})
	if err != nil || p.Boot != bootKernel || p.Seed != seedInject || p.Root != "/dev/vda1" {
		t.Fatalf("firecracker plan: %+v %v", p, err)
	}
	if _, err := d.planBoot(Firecracker, map[string]string{"microvm.boot": "firmware"}); err == nil {
		t.Fatal("firecracker accepted firmware boot")
	}
	// Cloud Hypervisor: firmware if there is one, ISO seed.
	p, err = d.planBoot(CloudHypervisor, map[string]string{"microvm.firmware": "https://x/CLOUDHV.fd"})
	if err != nil || p.Boot != bootFirmware || p.Seed != seedISO {
		t.Fatalf("ch plan: %+v %v", p, err)
	}
	// ... unless the template asks for kernel boot.
	p, err = d.planBoot(CloudHypervisor, map[string]string{"microvm.firmware": "x", "microvm.boot": "kernel", "microvm.root": "/dev/vda2", "microvm.cmdline": "quiet"})
	if err != nil || p.Boot != bootKernel || p.Root != "/dev/vda2" || p.Extra != "quiet" {
		t.Fatalf("ch kernel plan: %+v %v", p, err)
	}
	// No kernel and no firmware: a clear error.
	d2 := testDriver(t, Config{})
	if _, err := d2.planBoot(CloudHypervisor, map[string]string{}); err == nil {
		t.Fatal("plan without boot files accepted")
	}
	if _, err := d2.planBoot(Firecracker, map[string]string{}); err == nil || !strings.Contains(err.Error(), "kernel") {
		t.Fatalf("firecracker without kernel: %v", err)
	}
	if _, err := d.planBoot(Firecracker, map[string]string{"microvm.seed": "floppy"}); err == nil {
		t.Fatal("unknown seed format accepted")
	}
	if _, err := d.resolveBackend(map[string]string{"microvm.backend": "qemu"}); err == nil {
		t.Fatal("unknown backend accepted")
	}
	// Template, then spec params.
	m := mergedParams(map[string]string{"a": "1", "b": "2"}, map[string]string{"b": "3"})
	if m["a"] != "1" || m["b"] != "3" {
		t.Fatalf("merged: %v", m)
	}
}

func TestCmdline(t *testing.T) {
	fc := cmdline(Firecracker, "/dev/vda1", "quiet loglevel=3")
	for _, w := range []string{"console=ttyS0", "root=/dev/vda1", "rootfstype=ext4", "pci=off", "fstab=no", "quiet", "loglevel=3"} {
		if !strings.Contains(fc, w) {
			t.Errorf("cmdline lacks %q: %s", w, fc)
		}
	}
	if strings.Contains(cmdline(CloudHypervisor, "/dev/vda1", ""), "pci=off") {
		t.Error("cloud-hypervisor needs PCI")
	}
}

func TestFirecrackerConfig(t *testing.T) {
	dir := t.TempDir()
	l := launch{ID: "abc", Dir: dir, Sock: dir + "/vmm.sock", VCPUs: 2, RAMMB: 512, Disk: "/d/disk.raw", Seed: "/d/seed.img",
		Tap: "tbm1", MAC: "06:00:00:00:00:01", Kernel: "/k/vmlinux", Cmdline: "console=ttyS0"}
	args, err := firecracker{}.prepare(l)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(args, " ") != "--api-sock "+dir+"/vmm.sock --id tb-abc --config-file "+dir+"/firecracker.json" {
		t.Fatalf("args %v", args)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "firecracker.json"))
	var cfg struct {
		BootSource struct {
			Kernel string `json:"kernel_image_path"`
			Args   string `json:"boot_args"`
		} `json:"boot-source"`
		Drives []struct {
			ID       string `json:"drive_id"`
			Path     string `json:"path_on_host"`
			ReadOnly bool   `json:"is_read_only"`
		} `json:"drives"`
		Machine struct {
			VCPU int   `json:"vcpu_count"`
			Mem  int64 `json:"mem_size_mib"`
		} `json:"machine-config"`
		Net []struct {
			MAC string `json:"guest_mac"`
			Tap string `json:"host_dev_name"`
		} `json:"network-interfaces"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.BootSource.Kernel != "/k/vmlinux" || cfg.Machine.VCPU != 2 || cfg.Machine.Mem != 512 || len(cfg.Drives) != 2 ||
		cfg.Drives[0].Path != "/d/disk.raw" || cfg.Drives[0].ReadOnly || !cfg.Drives[1].ReadOnly || cfg.Net[0].Tap != "tbm1" || cfg.Net[0].MAC != "06:00:00:00:00:01" {
		t.Fatalf("config %s", b)
	}
	// Without a seed disk only the root disk is configured; no kernel is an error.
	l.Seed = ""
	if _, err := (firecracker{}).prepare(l); err != nil {
		t.Fatal(err)
	}
	l.Kernel = ""
	if _, err := (firecracker{}).prepare(l); err == nil {
		t.Fatal("kernel-less firecracker accepted")
	}
}

func TestCloudHypervisorArgs(t *testing.T) {
	l := launch{ID: "abc", Dir: "/d", Sock: "/d/vmm.sock", VCPUs: 1, RAMMB: 256, Disk: "/d/disk.raw", Seed: "/d/seed.img",
		Tap: "tbm1", MAC: "06:00:00:00:00:01", Firmware: "/fw/CLOUDHV.fd", Console: "/d/console.log"}
	args, err := cloudHypervisor{}.prepare(l)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(args, " ")
	for _, w := range []string{"--api-socket path=/d/vmm.sock", "--cpus boot=1", "--memory size=256M", "--kernel /fw/CLOUDHV.fd",
		"--disk path=/d/disk.raw,image_type=raw path=/d/seed.img,readonly=on,image_type=raw", "--net tap=tbm1,mac=06:00:00:00:00:01", "--serial file=/d/console.log"} {
		if !strings.Contains(got, w) {
			t.Errorf("args lack %q: %s", w, got)
		}
	}
	if strings.Contains(got, "--cmdline") {
		t.Errorf("firmware boot with cmdline: %s", got)
	}
	l.Kernel, l.Cmdline = "/k/vmlinux", "root=/dev/vda1"
	args, _ = cloudHypervisor{}.prepare(l)
	if got = strings.Join(args, " "); !strings.Contains(got, "--kernel /k/vmlinux --cmdline root=/dev/vda1") || strings.Contains(got, "CLOUDHV") {
		t.Errorf("kernel boot args: %s", got)
	}
	if _, err := (cloudHypervisor{}).prepare(launch{}); err == nil {
		t.Fatal("bootless cloud-hypervisor accepted")
	}
}

func TestCPUMax(t *testing.T) {
	if got := cpuMax(25, 4); got != "100000 100000" { // 25% of 4 cores = 1 core
		t.Fatalf("25%% of 4: %s", got)
	}
	if got := cpuMax(0, 4); got != "max 100000" {
		t.Fatalf("no cap: %s", got)
	}
	if got := cpuMax(1, 1); got != "1000 100000" {
		t.Fatalf("min quota: %s", got)
	}
}

// Every VMM gets its own cgroup (so it is not part of the agent's service
// unit), capped or not; only capped devices get a cpu.max.
func TestApplyCgroupOwnCgroupForEveryDevice(t *testing.T) {
	root := t.TempDir()
	if err := applyCgroup(root, "free", 1234, 0, 4); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "free", "cgroup.procs")); err != nil || strings.TrimSpace(string(b)) != "1234" {
		t.Fatalf("uncapped device not moved into its cgroup: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(root, "free", "cpu.max")); err == nil {
		t.Fatal("uncapped device got a cpu.max")
	}
	if err := applyCgroup(root, "capped", 4321, 25, 4); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "capped", "cpu.max")); string(b) != "100000 100000" {
		t.Fatalf("cpu.max %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "capped", "cgroup.procs")); strings.TrimSpace(string(b)) != "4321" {
		t.Fatalf("cgroup.procs %q", b)
	}
	_ = os.Remove(filepath.Join(root, "free", "cgroup.procs")) // a real cgroup directory has no files to remove
	removeCgroup(root, "free")
	if _, err := os.Stat(filepath.Join(root, "free")); err == nil {
		t.Fatal("cgroup not removed")
	}
}

func TestProcHelpers(t *testing.T) {
	stat := "1234 (fire (cracker)) S 1 1 1 0 -1 4194560 100 0 0 0 5 7 0 0 20 0 3 0 100 1000 100 18446744073709551615"
	if procState(stat) != 'S' || procState("1 (x) Z 0") != 'Z' || procState("garbage") != 0 {
		t.Fatal("procState")
	}
	if !alive(os.Getpid()) || alive(1<<30) {
		t.Fatal("alive")
	}
	if rss := procRSSMB(os.Getpid()); rss <= 0 {
		t.Fatalf("rss %d", rss)
	}
	if ns, ok := procTimes(os.Getpid()); !ok || ns < 0 {
		t.Fatalf("times %v %v", ns, ok)
	}
}

// A fake VMM (sleep with the socket path in its arguments) is adopted by
// pid file and recognized only while its command line names the socket.
func TestSpawnAdoptAndKill(t *testing.T) {
	dir := t.TempDir()
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	// argv[0] of the fake VMM is the socket path (as in the real command line).
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	pid, err := spawn(bash, []string{"-c", `exec -a "$0" ` + sleep + ` 60`, sockFile(dir)}, dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100 && readPid(dir) != pid; i++ { // until the exec happened
		time.Sleep(10 * time.Millisecond)
	}
	if got := readPid(dir); got != pid {
		t.Fatalf("readPid %d, want %d", got, pid)
	}
	// A pid file pointing at an unrelated process is not a VMM.
	other := t.TempDir()
	_ = os.WriteFile(pidFile(other), []byte(fmt.Sprint(os.Getpid())), 0o600)
	if readPid(other) != 0 {
		t.Fatal("unrelated process adopted")
	}
	killVMM(context.Background(), dir, pid)
	for i := 0; i < 100 && alive(pid); i++ { // the process is reaped asynchronously
		time.Sleep(10 * time.Millisecond)
	}
	if readPid(dir) != 0 || alive(pid) {
		t.Fatalf("VMM still there after kill: readPid=%d alive=%v", readPid(dir), alive(pid))
	}
}

func TestStateRoundTripAndSlots(t *testing.T) {
	d := testDriver(t, Config{})
	if _, err := d.load("nope"); err != errNoDevice {
		t.Fatalf("load missing: %v", err)
	}
	spec := &agentv1.DeviceSpec{DeviceId: "d1", Hostname: "h", Resources: &agentv1.Resources{Vcpus: 2, RamMb: 300, CpuCapPercent: 40}}
	plan := &bootPlan{Boot: bootKernel, Root: "/dev/vda1", Seed: seedInject}
	st, release, err := d.newState("d1", Firecracker, plan, spec)
	if err != nil {
		t.Fatal(err)
	}
	if st.Slot != 0 || st.Guest != "10.77.0.2" || st.VCPUs != 2 || st.RAMMB != 300 || st.CPUCap != 40 || st.Tap != "tbm0" {
		t.Fatalf("state %+v", st)
	}
	// While d1 is being created its slot is reserved, afterwards it's in use.
	st2, release2, err := d.newState("d2", Firecracker, plan, spec)
	if err != nil || st2.Slot != 1 {
		t.Fatalf("second slot %v %v", st2, err)
	}
	release2()
	if err := os.MkdirAll(d.deviceDir("d1"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := d.save(st); err != nil {
		t.Fatal(err)
	}
	release()
	got, err := d.load("d1")
	if err != nil || *got != *st {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	st3, release3, _ := d.newState("d3", Firecracker, plan, spec)
	defer release3()
	if st3.Slot != 1 {
		t.Fatalf("slot of d1 not respected: %d", st3.Slot)
	}
	// Status / List / AppliedResources of a stopped device.
	_ = os.WriteFile(filepath.Join(d.deviceDir("d1"), diskName), nil, 0o600)
	_ = os.Truncate(filepath.Join(d.deviceDir("d1"), diskName), 3<<30)
	s, err := d.Status(context.Background(), "d1")
	if err != nil || s.State != agentv1.DeviceState_DEVICE_STATE_STOPPED || s.InternalIp != "" {
		t.Fatalf("status %+v %v", s, err)
	}
	if s, _ := d.Status(context.Background(), "gone"); s.State != agentv1.DeviceState_DEVICE_STATE_DESTROYED {
		t.Fatalf("status of missing device: %v", s.State)
	}
	if l, _ := d.List(context.Background()); len(l) != 1 || l[0].DeviceId != "d1" {
		t.Fatalf("list %v", l)
	}
	r, err := d.AppliedResources(context.Background(), "d1")
	if err != nil || r.StorageGb != 3 || r.Vcpus != 2 || r.RamMb != 300 {
		t.Fatalf("applied %+v %v", r, err)
	}
	if r, _ := d.AppliedResources(context.Background(), "gone"); r != nil {
		t.Fatal("applied resources of a missing device")
	}
}

func TestResizeStopped(t *testing.T) {
	d := testDriver(t, Config{})
	spec := &agentv1.DeviceSpec{DeviceId: "r1", Hostname: "h", Resources: &agentv1.Resources{Vcpus: 1, RamMb: 256}}
	st, rel, _ := d.newState("r1", Firecracker, &bootPlan{Boot: bootKernel, Root: "/dev/vda1", Seed: seedInject}, spec)
	rel()
	_ = os.MkdirAll(d.deviceDir("r1"), 0o750)
	_ = os.WriteFile(filepath.Join(d.deviceDir("r1"), diskName), nil, 0o600)
	_ = os.Truncate(filepath.Join(d.deviceDir("r1"), diskName), 2<<30)
	if err := d.save(st); err != nil {
		t.Fatal(err)
	}
	spec.Resources = &agentv1.Resources{Vcpus: 4, RamMb: 1024, CpuCapPercent: 50, StorageGb: 5}
	if err := d.Resize(context.Background(), spec, driver.ResizeRequest{CPURAM: true, Disk: true, Live: true}); err == nil {
		t.Fatal("live resize accepted")
	}
	if err := d.Resize(context.Background(), spec, driver.ResizeRequest{CPURAM: true, Disk: true}); err != nil {
		t.Fatal(err)
	}
	r, _ := d.AppliedResources(context.Background(), "r1")
	if r.Vcpus != 4 || r.RamMb != 1024 || r.CpuCapPercent != 50 || r.StorageGb != 5 {
		t.Fatalf("applied %+v", r)
	}
	// Disks never shrink.
	spec.Resources.StorageGb = 1
	if err := d.Resize(context.Background(), spec, driver.ResizeRequest{Disk: true}); err != nil {
		t.Fatal(err)
	}
	if r, _ := d.AppliedResources(context.Background(), "r1"); r.StorageGb != 5 {
		t.Fatalf("disk shrank to %d GB", r.StorageGb)
	}
}

func TestDestroyMissingAndCleansUp(t *testing.T) {
	d := testDriver(t, Config{})
	rec := &recorder{}
	d.net.run = rec.run
	if err := d.Destroy(context.Background(), "never-existed"); err != nil {
		t.Fatal(err)
	}
	spec := &agentv1.DeviceSpec{DeviceId: "x1", Hostname: "h"}
	st, rel, _ := d.newState("x1", Firecracker, &bootPlan{Boot: bootKernel, Root: "/dev/vda1", Seed: seedInject}, spec)
	rel()
	_ = os.MkdirAll(d.deviceDir("x1"), 0o750)
	_ = d.save(st)
	if err := d.Destroy(context.Background(), "x1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(d.deviceDir("x1")); err == nil {
		t.Fatal("device dir left behind")
	}
	if !rec.has("ip link del tbm0") {
		t.Fatalf("TAP not removed: %v", rec.cmds)
	}
}

func TestCapabilities(t *testing.T) {
	d := testDriver(t, Config{Firecracker: "/nonexistent/fc", CloudHypervisor: "/nonexistent/ch", KVMDevice: "/nonexistent/kvm"})
	c := d.Capabilities(context.Background())
	if c.Name != "microvm" || c.Healthy || len(c.Backends) != 0 || !strings.Contains(c.Message, "KVM") {
		t.Fatalf("caps %+v", c)
	}
	if !c.Backups || !c.BackupArtifacts || !c.ImageCapture || c.Resize == nil || !c.Resize.Disk || len(c.NetworkPolicies) != 2 {
		t.Fatalf("caps %+v", c)
	}
	// Backends are the installed ones.
	sh, _ := exec.LookPath("sh")
	d = testDriver(t, Config{Firecracker: sh, CloudHypervisor: "/nonexistent/ch"})
	if b := d.backends(); len(b) != 1 || b[0] != Firecracker {
		t.Fatalf("backends %v", b)
	}
}

func TestNetOnlySeed(t *testing.T) {
	s := netOnlySeed("d1", "box", "d1-restore-1", []byte("version: 2\n"))
	if !strings.Contains(string(s.MetaData), "instance-id: d1-restore-1") || !strings.Contains(string(s.UserData), "ssh_deletekeys: false") || string(s.NetworkConfig) != "version: 2\n" {
		t.Fatalf("seed %+v", s)
	}
}

// buildGPT writes a minimal GPT with the given partition start LBAs
// (slot order, 0 = empty) into f.
func buildGPT(t *testing.T, path string, starts []uint64) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	hdr := make([]byte, 512)
	copy(hdr, "EFI PART")
	binary.LittleEndian.PutUint64(hdr[72:], 2)                   // entries start at LBA 2
	binary.LittleEndian.PutUint32(hdr[80:], uint32(len(starts))) // number of entries
	binary.LittleEndian.PutUint32(hdr[84:], 128)                 // entry size
	if _, err := f.WriteAt(hdr, 512); err != nil {
		t.Fatal(err)
	}
	for i, s := range starts {
		e := make([]byte, 128)
		if s != 0 {
			copy(e, []byte{0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4})
			binary.LittleEndian.PutUint64(e[32:], s)
		}
		if _, err := f.WriteAt(e, 1024+int64(i)*128); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGPTPartitionOffset(t *testing.T) {
	p := filepath.Join(t.TempDir(), "d.raw")
	buildGPT(t, p, []uint64{262144, 0, 2048})
	if off, err := rootOffset(p, "/dev/vda1"); err != nil || off != 262144*512 {
		t.Fatalf("p1: %d %v", off, err)
	}
	if off, err := rootOffset(p, "/dev/vda3"); err != nil || off != 2048*512 {
		t.Fatalf("p3: %d %v", off, err)
	}
	if _, err := rootOffset(p, "/dev/vda2"); err == nil {
		t.Fatal("empty partition accepted")
	}
	if _, err := rootOffset(p, "/dev/vda9"); err == nil {
		t.Fatal("missing partition accepted")
	}
	if off, err := rootOffset(p, "/dev/vda"); err != nil || off != 0 {
		t.Fatalf("whole disk: %d %v", off, err)
	}
	empty := filepath.Join(t.TempDir(), "e.raw")
	_ = os.WriteFile(empty, make([]byte, 4096), 0o600)
	if _, err := rootOffset(empty, "/dev/vda1"); err == nil {
		t.Fatal("disk without GPT accepted")
	}
}

// injectSeed writes the NoCloud files into an ext4 filesystem inside a
// partition of a raw disk (real mke2fs/debugfs; skipped without e2fsprogs).
func TestInjectSeed(t *testing.T) {
	for _, tool := range []string{"mke2fs", "debugfs"} {
		if _, err := lookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "d.raw")
	const startLBA = 2048
	buildGPT(t, disk, []uint64{startLBA})
	if err := os.Truncate(disk, 16<<20); err != nil {
		t.Fatal(err)
	}
	mk, _ := lookPath("mke2fs")
	if out, err := exec.Command(mk, "-q", "-F", "-t", "ext4", "-E", fmt.Sprintf("offset=%d", startLBA*512), disk, "8M").CombinedOutput(); err != nil {
		t.Fatalf("mke2fs: %v %s", err, out)
	}
	d := testDriver(t, Config{})
	seed, err := cloudinit.Linux(cloudinit.Params{InstanceID: "i-1", Hostname: "box", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	seed.NetworkConfig = []byte("version: 2\n")
	for round := 0; round < 2; round++ { // the second round replaces the files
		if round == 1 {
			seed.MetaData = []byte("instance-id: i-2\nlocal-hostname: box\n")
		}
		if err := d.injectSeed(context.Background(), disk, "/dev/vda1", seed); err != nil {
			t.Fatal(err)
		}
		if fi, _ := os.Stat(disk); os.Geteuid() == 0 && fi.Sys().(*syscall.Stat_t).Uid != 0 {
			t.Fatal("the disk stayed owned by the unprivileged user")
		}
		dbg, _ := lookPath("debugfs")
		out, err := exec.Command(dbg, "-R", "cat "+seedDir+"/meta-data", fmt.Sprintf("%s?offset=%d", disk, startLBA*512)).Output()
		if err != nil || !strings.Contains(string(out), fmt.Sprintf("i-%d", round+1)) {
			t.Fatalf("round %d: meta-data %q %v", round, out, err)
		}
		nc, _ := exec.Command(dbg, "-R", "cat "+seedDir+"/network-config", fmt.Sprintf("%s?offset=%d", disk, startLBA*512)).Output()
		if string(nc) != "version: 2\n" {
			t.Fatalf("network-config %q", nc)
		}
	}
	// A disk without a filesystem is an error, not a silent success.
	bad := filepath.Join(dir, "bad.raw")
	buildGPT(t, bad, []uint64{startLBA})
	_ = os.Truncate(bad, 16<<20)
	if err := d.injectSeed(context.Background(), bad, "/dev/vda1", seed); err == nil {
		t.Fatal("seed injected into a disk without filesystem")
	}
}

func TestISOSeedAndRawCopy(t *testing.T) {
	d := testDriver(t, Config{})
	st := &state{ID: "s1", Seed: seedISO}
	_ = os.MkdirAll(d.deviceDir("s1"), 0o750)
	seed, _ := cloudinit.Linux(cloudinit.Params{InstanceID: "s1", Hostname: "h"})
	seed.NetworkConfig = []byte("version: 2\n")
	if err := d.installSeed(context.Background(), st, seed); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(d.deviceDir("s1"), seedName))
	if err != nil || fi.Size() < 2048 {
		t.Fatalf("iso: %v %v", fi, err)
	}
	// Raw images are copied sparse and grown, never shrunk.
	src := filepath.Join(t.TempDir(), "base.raw")
	_ = os.WriteFile(src, []byte("data"), 0o600)
	_ = os.Truncate(src, 1<<20)
	dst := filepath.Join(d.deviceDir("s1"), diskName)
	if err := d.copyDisk(context.Background(), src, dst, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if isQcow2(dst) {
		t.Fatal("raw detected as qcow2")
	}
	if err := growDisk(dst, 1); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dst); fi.Size() != 1<<30 {
		t.Fatalf("size %d", fi.Size())
	}
	if err := growDisk(dst, 0); err != nil {
		t.Fatal(err)
	}
	_ = growDisk(dst, 0)
	if fi, _ := os.Stat(dst); fi.Size() != 1<<30 {
		t.Fatal("disk changed size")
	}
}

func TestQcow2Conversion(t *testing.T) {
	qi, err := lookPath("qemu-img")
	if err != nil {
		t.Skip("qemu-img not installed")
	}
	d := testDriver(t, Config{})
	src := filepath.Join(t.TempDir(), "base.qcow2")
	if out, err := exec.Command(qi, "create", "-q", "-f", "qcow2", src, "8M").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if !isQcow2(src) {
		t.Fatal("qcow2 not detected")
	}
	dst := filepath.Join(t.TempDir(), "disk.raw")
	if err := d.copyDisk(context.Background(), src, dst, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dst); err != nil || fi.Size() != 8<<20 || isQcow2(dst) {
		t.Fatalf("converted disk: %v %v", fi, err)
	}
	// The converted base is cached for the next device.
	if ents, _ := os.ReadDir(d.baseDir()); len(ents) != 1 {
		t.Fatalf("base cache: %v", ents)
	}
}

func TestBackupRestoreFiles(t *testing.T) {
	d := testDriver(t, Config{})
	spec := &agentv1.DeviceSpec{DeviceId: "b1", Hostname: "h", Resources: &agentv1.Resources{Vcpus: 1, RamMb: 256}}
	st, rel, _ := d.newState("b1", CloudHypervisor, &bootPlan{Boot: bootFirmware, Root: "/dev/vda1", Seed: seedISO}, spec)
	rel()
	dev := d.deviceDir("b1")
	_ = os.MkdirAll(dev, 0o750)
	_ = os.WriteFile(filepath.Join(dev, diskName), []byte("disk-v1"), 0o600)
	_ = os.WriteFile(filepath.Join(dev, seedName), []byte("seed-v1"), 0o600)
	if err := d.save(st); err != nil {
		t.Fatal(err)
	}
	bdir := t.TempDir()
	if _, err := d.CreateBackup(context.Background(), spec, driver.Backup{ID: "x", Dir: bdir}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	exp, err := d.ExportBackup(context.Background(), spec, driver.Backup{Dir: bdir}, t.TempDir(), func(string) {})
	if err != nil || exp.Dir != bdir || exp.Params["boot"] != bootFirmware || exp.MinStorageGB != 1 {
		t.Fatalf("export %+v %v", exp, err)
	}
	// Change the disk, then restore: the backup's disk and seed come back.
	_ = os.WriteFile(filepath.Join(dev, diskName), []byte("disk-v2"), 0o600)
	rec := &recorder{}
	d.net.run = rec.run
	if err := d.RestoreBackup(context.Background(), spec, driver.Backup{ID: "x", Dir: bdir}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dev, diskName)); string(b) != "disk-v1" {
		t.Fatalf("disk after restore: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dev, seedName)); string(b) != "seed-v1" {
		t.Fatalf("seed after restore (same address keeps it): %q", b)
	}
	// Restoring into a device with another address regenerates the seed.
	other, rel2, _ := d.newState("b2", CloudHypervisor, &bootPlan{Boot: bootFirmware, Root: "/dev/vda1", Seed: seedISO}, &agentv1.DeviceSpec{DeviceId: "b2", Hostname: "h2"})
	defer rel2()
	if other.Guest == st.Guest {
		other.Slot, other.Guest = st.Slot+1, "10.77.0.6"
	}
	_ = os.MkdirAll(d.deviceDir("b2"), 0o750)
	if err := d.applyFiles(context.Background(), other, "h2", bdir, false, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(d.deviceDir("b2"), seedName)); string(b) == "seed-v1" || len(b) < 2048 {
		t.Fatal("seed not regenerated for the new address")
	}
	// A backup of another backend is refused.
	other.Backend = Firecracker
	if err := d.applyFiles(context.Background(), other, "h2", bdir, false, func(string) {}); err == nil || !strings.Contains(err.Error(), "backup") {
		t.Fatalf("backend mismatch: %v", err)
	}
}

func TestImportBackupRejectsWrongBackend(t *testing.T) {
	d := testDriver(t, Config{Firecracker: "/bin/sh", Kernel: "/k"})
	dir := t.TempDir()
	m, _ := json.Marshal(meta{Backend: CloudHypervisor, Boot: bootFirmware, Root: "/dev/vda1", Seed: seedISO})
	_ = os.WriteFile(filepath.Join(dir, metaName), m, 0o600)
	_ = os.WriteFile(filepath.Join(dir, diskName), []byte("x"), 0o600)
	spec := &agentv1.DeviceSpec{DeviceId: "i1", Hostname: "h", Template: &agentv1.TemplateSpec{Params: map[string]string{"microvm.backend": Firecracker}}}
	err := d.ImportBackup(context.Background(), spec, dir, &agentv1.ArtifactInfo{Backend: Firecracker}, func(string) {})
	if err == nil {
		t.Fatal("backup of another backend imported")
	}
	if _, serr := os.Stat(d.deviceDir("i1")); serr == nil {
		t.Fatal("partial device left behind")
	}
}

func TestArtifactBackend(t *testing.T) {
	d := testDriver(t, Config{Firecracker: "/bin/sh"})
	spec := &agentv1.DeviceSpec{DeviceId: "ab", Template: &agentv1.TemplateSpec{Params: map[string]string{"microvm.backend": Firecracker}}}
	if b := d.ArtifactBackend(spec); b != Firecracker {
		t.Fatalf("backend of a new device: %q", b)
	}
	_ = os.MkdirAll(d.deviceDir("ab"), 0o750)
	_ = d.save(&state{ID: "ab", Backend: CloudHypervisor})
	if b := d.ArtifactBackend(spec); b != CloudHypervisor {
		t.Fatalf("backend of an existing device: %q", b)
	}
}

// qcowWithBacking is a qcow2 file naming backing as its backing file.
func qcowWithBacking(t *testing.T, path, backing string) {
	t.Helper()
	if qi, err := lookPath("qemu-img"); err == nil {
		if out, err := exec.Command(qi, "create", "-q", "-f", "qcow2", "-b", backing, "-F", "raw", path).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		return
	}
	b := make([]byte, 4096)
	copy(b, "QFI\xfb")
	binary.BigEndian.PutUint32(b[4:], 3)
	binary.BigEndian.PutUint64(b[8:], 512)
	binary.BigEndian.PutUint32(b[16:], uint32(len(backing)))
	binary.BigEndian.PutUint64(b[24:], 8<<20)
	binary.BigEndian.PutUint32(b[100:], 104)
	copy(b[512:], backing)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCopyDiskRefusesBackingFile(t *testing.T) {
	d := testDriver(t, Config{})
	src := filepath.Join(t.TempDir(), "evil.qcow2")
	qcowWithBacking(t, src, "/etc/hostname")
	dst := filepath.Join(t.TempDir(), "disk.raw")
	err := d.copyDisk(context.Background(), src, dst, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "backing file") {
		t.Fatalf("image with a backing file accepted: %v", err)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("disk was created")
	}
}

// A guest can write a qcow2 header naming a host file into its raw disk;
// capturing must keep those bytes as they are (convert -f raw), not follow
// the header.
func TestCaptureTreatsGuestDiskAsRaw(t *testing.T) {
	qi, err := lookPath("qemu-img")
	if err != nil {
		t.Skip("qemu-img not installed")
	}
	d := testDriver(t, Config{})
	spec := &agentv1.DeviceSpec{DeviceId: "c1", Hostname: "h", Resources: &agentv1.Resources{Vcpus: 1, RamMb: 256}}
	st, rel, _ := d.newState("c1", CloudHypervisor, &bootPlan{Boot: bootFirmware, Root: "/dev/vda1", Seed: seedISO}, spec)
	rel()
	_ = os.MkdirAll(d.deviceDir("c1"), 0o750)
	if err := d.save(st); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("TOP-SECRET-HOST-FILE"), 0o600); err != nil {
		t.Fatal(err)
	}
	hdr := filepath.Join(t.TempDir(), "hdr.qcow2")
	if out, err := exec.Command(qi, "create", "-q", "-f", "qcow2", "-b", secret, "-F", "raw", hdr, "1M").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	guest, _ := os.ReadFile(hdr)
	disk := make([]byte, 1<<20)
	copy(disk, guest)
	bdir := t.TempDir()
	if err := os.WriteFile(filepath.Join(bdir, diskName), disk, 0o600); err != nil {
		t.Fatal(err)
	}
	staging := t.TempDir()
	out, err := d.CaptureImage(context.Background(), spec, driver.ImageCapture{ID: "i", Staging: staging, Backup: &driver.Backup{ID: "b", Dir: bdir}}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	back := filepath.Join(t.TempDir(), "back.raw")
	if o, err := exec.Command(qi, "convert", "-f", "qcow2", "-O", "raw", out.Path, back).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, o)
	}
	got, _ := os.ReadFile(back)
	if !bytes.Equal(got, disk) {
		t.Fatal("the captured image is not the guest's raw bytes")
	}
	if bytes.Contains(got, []byte("TOP-SECRET")) {
		t.Fatal("host file leaked into the capture")
	}
	if i, err := qimg.Check(context.Background(), out.Path, "qcow2"); err != nil || !i.Standalone() {
		t.Fatalf("captured image not standalone: %v", err)
	}
}

func TestMergedParamsKeepSecurityKeysFromTemplate(t *testing.T) {
	tpl := map[string]string{"microvm.kernel": "/opt/vmlinux", "microvm.kernel_sha256": "aa", "microvm.backend": "firecracker", "other": "t"}
	spec := map[string]string{
		"microvm.kernel": "/etc/shadow", "microvm.firmware": "https://evil/fw", "microvm.firmware_sha256": "bb", "microvm.kernel_sha256": "cc",
		"microvm.backend": "cloud-hypervisor", "microvm.cmdline": "quiet", "other": "s",
	}
	got := mergedParams(tpl, spec)
	if got["microvm.kernel"] != "/opt/vmlinux" || got["microvm.kernel_sha256"] != "aa" || got["microvm.firmware"] != "" || got["microvm.firmware_sha256"] != "" {
		t.Errorf("boot files taken from the spec: %v", got)
	}
	if got["microvm.backend"] != "cloud-hypervisor" || got["microvm.cmdline"] != "quiet" || got["other"] != "s" {
		t.Errorf("spec params lost: %v", got)
	}
}

// fakeNft is a stateful stand-in for nft: it remembers the ruleset that was
// loaded and lists chains and sets from what the test says is "installed".
type fakeNft struct {
	mu        sync.Mutex
	loaded    []string
	installed bool
	chains    string
	offline   string
	guests    string
}

func (f *fakeNft) run(_ context.Context, stdin, name string, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if name != "nft" {
		return "", nil
	}
	switch {
	case len(args) >= 2 && args[0] == "-f":
		f.loaded = append(f.loaded, stdin)
		f.installed, f.chains = true, "chains-v1"
		f.offline, f.guests = "", ""
		for _, m := range regexp.MustCompile(`"(tbm\d+)" \. ([0-9.]+)`).FindAllStringSubmatch(stdin, -1) {
			f.guests += `"` + m[1] + `" . ` + m[2] + " "
		}
		if m := regexp.MustCompile(`set offline \{ type ifname; elements = \{ ([^}]*) \}`).FindStringSubmatch(stdin); m != nil {
			f.offline = m[1]
		}
		return "", nil
	case len(args) >= 2 && args[0] == "list" && args[1] == "chain":
		if !f.installed {
			return "", errors.New("no such table")
		}
		return f.chains + " " + args[len(args)-1], nil
	case len(args) >= 2 && args[0] == "list" && args[1] == "set":
		if !f.installed {
			return "", errors.New("no such table")
		}
		if args[len(args)-1] == nftOfflineSet {
			return "set offline { elements = { " + f.offline + " } }", nil
		}
		return "set guests { elements = { " + f.guests + " } }", nil
	}
	return "", nil
}

func TestEnsureFirewallRepairsTampering(t *testing.T) {
	f := &fakeNft{}
	n := &hostNet{subnet: netip.MustParsePrefix("10.77.0.0/16"), run: f.run}
	n.track("tbm0", netip.MustParseAddr("10.77.0.2"), false)
	n.track("tbm1", netip.MustParseAddr("10.77.0.6"), true)
	ctx := context.Background()
	ensure := func(want bool, why string) {
		t.Helper()
		created, err := n.ensureFirewall(ctx)
		if err != nil || created != want {
			t.Fatalf("%s: created=%v err=%v, want created=%v", why, created, err, want)
		}
	}
	ensure(true, "first call replaces whatever is there")
	if last := f.loaded[len(f.loaded)-1]; !strings.Contains(last, `"tbm1" . 10.77.0.6`) || !strings.Contains(last, `set offline { type ifname; elements = { "tbm1" }; }`) {
		t.Fatalf("recreated ruleset lacks the set elements:\n%s", last)
	}
	ensure(false, "nothing changed")

	f.chains = "chains-with-the-drop-rules-removed"
	ensure(true, "rules changed")
	ensure(false, "after repair")

	f.offline = "" // somebody flushed the offline set: the device is online now
	ensure(true, "offline set flushed")
	f.guests = ""
	ensure(true, "guest set flushed")
	f.guests += `"tbm9" . 10.77.0.38 ` // an extra pair
	ensure(true, "foreign set element")

	f.installed = false // table deleted
	ensure(true, "table deleted")
	ensure(false, "after repair")
	if len(f.loaded) < 6 {
		t.Fatalf("loaded %d rulesets", len(f.loaded))
	}

	// A device that was stopped leaves the sets.
	n.deleteTap(ctx, "tbm1")
	ensure(true, "sets differ after delete (the fake keeps its elements)")
}
