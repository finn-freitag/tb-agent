package hyperv

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

// --- fakes --------------------------------------------------------------------

type call struct {
	name string
	raw  []byte // JSON of the arguments
}

func (c call) decode(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(c.raw, v); err != nil {
		t.Fatal(err)
	}
}

// fakePS emulates the Hyper-V host behind the scripts: it knows the script
// constants (anything else is a test failure: scripts must be static) and
// keeps a table of VMs.
type fakePS struct {
	t       *testing.T
	mu      sync.Mutex
	scripts map[string]string
	vms     map[string]*vmInfo
	calls   []call
	fail    map[string]error // script name -> error
	sizes   map[string]int64 // VHDX files created by the fake
}

func newFakePS(t *testing.T) *fakePS {
	return &fakePS{t: t, vms: map[string]*vmInfo{}, fail: map[string]error{}, sizes: map[string]int64{}, scripts: map[string]string{
		scriptProbe: "probe", scriptSwitch: "switch", scriptGet: "get", scriptList: "list", scriptCreate: "create",
		scriptSetNotes: "notes", scriptPower: "power", scriptDestroy: "destroy", scriptACL: "acl", scriptBackup: "backup",
		scriptRestore: "restore", scriptResize: "resize", scriptCopy: "copy", scriptVHDSize: "vhdsize",
	}}
}

func (f *fakePS) named(name string) []call {
	var out []call
	for _, c := range f.calls {
		if c.name == name {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakePS) Run(ctx context.Context, script string, args any) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	name, ok := f.scripts[script]
	if !ok {
		f.t.Fatalf("unknown script (scripts must be package constants):\n%s", script)
	}
	raw, err := json.Marshal(args)
	if err != nil {
		f.t.Fatal(err)
	}
	f.calls = append(f.calls, call{name, raw})
	if err := f.fail[name]; err != nil {
		return nil, err
	}
	var a map[string]any
	_ = json.Unmarshal(raw, &a)
	str := func(k string) string { s, _ := a[k].(string); return s }
	num := func(k string) int64 { n, _ := a[k].(float64); return int64(n) }
	vm := f.vms[str("name")]
	jsonOf := func(v any) ([]byte, error) { return json.Marshal(v) }
	switch name {
	case "probe":
		return []byte(`{"cores":8,"acl":true,"switchExists":true}`), nil
	case "switch", "acl":
		return nil, nil
	case "get":
		if vm == nil {
			return []byte("null"), nil
		}
		return jsonOf(vm)
	case "list":
		l := []*vmInfo{}
		for _, v := range f.vms {
			if strings.HasPrefix(v.Name, "tb-") && strings.HasPrefix(v.Notes, "tossbox:") {
				l = append(l, v)
			}
		}
		return jsonOf(l)
	case "create":
		var c createArgs
		_ = json.Unmarshal(raw, &c)
		if c.ImportFrom != "" {
			if _, err := os.Stat(c.ImportFrom); err != nil {
				return nil, err
			}
		}
		f.sizes[c.Disk] = c.SizeBytes
		f.vms[c.Name] = &vmInfo{Name: c.Name, Notes: c.Notes, State: "Off", VCPUs: int(c.VCPUs), RAMMB: c.RAMBytes >> 20, Disk: c.Disk, Size: c.SizeBytes}
		return jsonOf(f.vms[c.Name])
	case "notes":
		vm.Notes = str("notes")
	case "power":
		switch str("action") {
		case "start":
			vm.State, vm.IP = "Running", "172.20.0.5"
		case "stop", "off":
			vm.State, vm.IP = "Off", ""
		}
	case "destroy":
		delete(f.vms, str("name"))
	case "backup":
		if err := os.WriteFile(str("dest"), []byte("vhdx"), 0o600); err != nil {
			return nil, err
		}
		return []byte(`{"size":21474836480}`), nil
	case "copy":
		b, err := os.ReadFile(str("src"))
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(str("dest"), b, 0o600); err != nil {
			return nil, err
		}
		return []byte(`{"size":21474836480}`), nil
	case "restore":
		vm.State = "Off"
		vm.Size = num("sizeBytes")
	case "resize":
		if a["cpuRam"] == true {
			vm.VCPUs, vm.RAMMB, vm.Notes = int(num("vcpus")), num("ramBytes")>>20, str("notes")
		}
		if a["disk"] == true {
			vm.Size = max(vm.Size, num("sizeBytes"))
		}
	case "vhdsize":
		return []byte(`{"size":10737418240}`), nil
	}
	return nil, nil
}

type fakeImages struct{ path string }

func (f fakeImages) Fetch(ctx context.Context, img *agentv1.ImageSpec, progress func(done, total int64)) (string, error) {
	progress(1, 2)
	return f.path, nil
}

type fakeLicenses struct{ released []string }

func (f *fakeLicenses) Resolve(id string, l *agentv1.LicenseSpec) (string, error) {
	return l.GetUserKey(), nil
}
func (f *fakeLicenses) Release(id string) { f.released = append(f.released, id) }

type harness struct {
	ps       *fakePS
	d        *Driver
	lic      *fakeLicenses
	root     string
	qemuArgs [][]string
}

func setup(t *testing.T, image []byte, mod func(*Config)) *harness {
	t.Helper()
	root := t.TempDir()
	img := filepath.Join(t.TempDir(), "image")
	if err := os.WriteFile(img, image, 0o600); err != nil {
		t.Fatal(err)
	}
	lic := &fakeLicenses{}
	c := Config{Path: root}
	if mod != nil {
		mod(&c)
	}
	ps := newFakePS(t)
	d, err := New(driver.Env{NodeName: "node1", Images: fakeImages{img}, Licenses: lic}, c, ps)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{ps: ps, d: d, lic: lic, root: root}
	d.exec = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		h.qemuArgs = append(h.qemuArgs, append([]string{name}, args...))
		return nil, os.WriteFile(args[len(args)-1], []byte("converted"), 0o600)
	}
	d.cores = 8
	return h
}

// qcowImage is a minimal self-contained qcow2 header, or one naming backing
// as its backing file.
// Real qemu-img output is used when installed (the check cross-validates).
func qcowImage(t *testing.T, backing string) []byte {
	t.Helper()
	if qi, err := exec.LookPath("qemu-img"); err == nil {
		p := filepath.Join(t.TempDir(), "i.qcow2")
		args := []string{"create", "-q", "-f", "qcow2"}
		if backing != "" {
			args = append(args, "-b", backing, "-F", "raw")
		}
		if out, err := exec.Command(qi, append(args, p, "1M")...).CombinedOutput(); err != nil {
			t.Fatalf("qemu-img: %v: %s", err, out)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b := make([]byte, 4096)
	copy(b, "QFI\xfb")
	binary.BigEndian.PutUint32(b[4:], 3)
	if backing != "" {
		binary.BigEndian.PutUint64(b[8:], 512)
		binary.BigEndian.PutUint32(b[16:], uint32(len(backing)))
		copy(b[512:], backing)
	}
	binary.BigEndian.PutUint64(b[24:], 1<<20)
	binary.BigEndian.PutUint32(b[100:], 104)
	return b
}

func linuxSpec(id string) *agentv1.DeviceSpec {
	return &agentv1.DeviceSpec{
		DeviceId: id, Hostname: "box1", Power: agentv1.PowerState_POWER_STATE_RUNNING,
		Template: &agentv1.TemplateSpec{
			Id: "debian-13", Family: "linux", GuestProfile: "cloud-init", DefaultUser: "tossbox",
			Image: &agentv1.ImageSpec{Url: "https://example.org/debian.qcow2", Format: "qcow2", Sha256: strings.Repeat("ab", 32)},
		},
		Resources:         &agentv1.Resources{Vcpus: 2, RamMb: 2048, StorageGb: 20, CpuCapPercent: 50},
		SshAuthorizedKeys: []string{"ssh-ed25519 AAAA test@x"},
		Services:          []*agentv1.ServiceSpec{{Name: "ssh", Username: "tossbox", Password: "pw-123456"}},
	}
}

func windowsSpec(id string) *agentv1.DeviceSpec {
	s := linuxSpec(id)
	s.Template = &agentv1.TemplateSpec{
		Id: "win11", Family: "windows", GuestProfile: "cloudbase-init", DefaultUser: "tossbox",
		Image: &agentv1.ImageSpec{Url: "local:win11.vhdx", Format: "vhdx"},
	}
	s.License = &agentv1.LicenseSpec{Mode: agentv1.LicenseMode_LICENSE_MODE_USER_KEY, UserKey: "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"}
	return s
}

func nop(agentv1.DeviceState, string) {}

// --- tests --------------------------------------------------------------------

func TestScriptsAreStaticAndShort(t *testing.T) {
	ps := newFakePS(t)
	for s, name := range ps.scripts {
		if n := len(prelude + s); n > maxScriptLen {
			t.Errorf("script %s is %d bytes (max %d)", name, n, maxScriptLen)
		}
		if strings.Contains(s, "%s") || strings.Contains(s, "Invoke-Expression") || strings.Contains(s, "iex ") {
			t.Errorf("script %s looks like it interpolates values", name)
		}
	}
}

func TestEnsureCreatesLinuxVM(t *testing.T) {
	h := setup(t, qcowImage(t, ""), nil)
	spec := linuxSpec("abc123")
	if err := h.d.Ensure(context.Background(), spec, nop); err != nil {
		t.Fatal(err)
	}
	// qemu-img converted the image once.
	if len(h.qemuArgs) != 1 {
		t.Fatalf("qemu-img calls: %v", h.qemuArgs)
	}
	q := strings.Join(h.qemuArgs[0], " ")
	if !strings.Contains(q, "convert -f qcow2 -O vhdx -o subformat=dynamic") {
		t.Errorf("qemu-img: %s", q)
	}
	cr := h.ps.named("create")
	if len(cr) != 1 {
		t.Fatalf("create calls: %d", len(cr))
	}
	var a createArgs
	cr[0].decode(t, &a)
	if a.Name != "tb-abc123" || a.Switch != "Default Switch" || a.SecureBoot != templateLinux || a.TPM {
		t.Errorf("create args: %+v", a)
	}
	if !strings.HasPrefix(a.Parent, filepath.Join(h.root, "bases", "tb-base-")) || !strings.HasSuffix(a.Parent, ".vhdx") {
		t.Errorf("parent: %s", a.Parent)
	}
	if a.Disk != filepath.Join(h.root, "vms", "tb-abc123", "tb-abc123.vhdx") || a.SizeBytes != 20<<30 || a.RAMBytes != 2048<<20 || a.VCPUs != 2 {
		t.Errorf("sizes: %+v", a)
	}
	if a.CapMax != 0 { // 50% of 8 cores on 2 vCPUs is more than the VM can use: uncapped
		t.Errorf("capMax %d", a.CapMax)
	}
	if b, err := os.ReadFile(a.ISO); err != nil || len(b) == 0 {
		t.Errorf("seed ISO missing: %v", err)
	}
	// The VM is marked ready only at the end, then started.
	if !strings.Contains(a.Notes, `"ready":false`) {
		t.Errorf("notes at create: %s", a.Notes)
	}
	vm := h.ps.vms["tb-abc123"]
	if m, ok := parseNotes(vm.Notes); !ok || !m.Ready || m.Device != "abc123" {
		t.Errorf("final notes: %s", vm.Notes)
	}
	if vm.State != "Running" {
		t.Errorf("state %s", vm.State)
	}
	// A second Ensure changes nothing.
	n := len(h.ps.calls)
	if err := h.d.Ensure(context.Background(), spec, nop); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.ps.calls[n:] {
		if c.name != "get" {
			t.Errorf("idempotent Ensure ran %s", c.name)
		}
	}
	// Base image is cached for the next device.
	if err := h.d.Ensure(context.Background(), linuxSpec("def456"), nop); err != nil {
		t.Fatal(err)
	}
	if len(h.qemuArgs) != 1 {
		t.Errorf("image converted again: %v", h.qemuArgs)
	}
}

func TestWindowsUsesVHDXAndTPM(t *testing.T) {
	vhdx := append([]byte("vhdxfile"), make([]byte, 64)...)
	h := setup(t, vhdx, nil)
	if err := h.d.Ensure(context.Background(), windowsSpec("w1"), nop); err != nil {
		t.Fatal(err)
	}
	if len(h.qemuArgs) != 0 {
		t.Errorf("VHDX must not go through qemu-img: %v", h.qemuArgs)
	}
	var a createArgs
	h.ps.named("create")[0].decode(t, &a)
	if a.SecureBoot != templateWindows || !a.TPM {
		t.Errorf("firmware: %+v", a)
	}
	if err := h.d.Ensure(context.Background(), windowsSpec("w2"), nop); err != nil {
		t.Fatal(err)
	}
	// Config / template params switch Secure Boot and the vTPM off.
	h2 := setup(t, vhdx, func(c *Config) { f := false; c.Windows.SecureBoot, c.Windows.TPM = &f, &f })
	if err := h2.d.Ensure(context.Background(), windowsSpec("w3"), nop); err != nil {
		t.Fatal(err)
	}
	h2.ps.named("create")[0].decode(t, &a)
	if a.SecureBoot != "off" || a.TPM {
		t.Errorf("firmware off: %+v", a)
	}
	s := linuxSpec("l9")
	s.Template.Params = map[string]string{"hyperv.secure_boot": "off"}
	if err := h2.d.Ensure(context.Background(), s, nop); err != nil {
		t.Fatal(err)
	}
	var b createArgs
	h2.ps.named("create")[1].decode(t, &b)
	if b.SecureBoot != "off" {
		t.Errorf("param override: %+v", b)
	}
	s.Template.Params = map[string]string{"hyperv.secure_boot": "maybe"}
	s.DeviceId = "l10"
	if err := h2.d.Ensure(context.Background(), s, nop); err == nil {
		t.Error("invalid secure_boot value accepted")
	}
}

func TestUntrustedValuesNeverReachScripts(t *testing.T) {
	h := setup(t, qcowImage(t, ""), nil)
	spec := linuxSpec("inj")
	evil := `'; Remove-Item C:\ -Recurse; '`
	spec.Hostname = evil
	spec.Services[0].Password = evil
	spec.SshAuthorizedKeys = []string{evil}
	if err := h.d.Ensure(context.Background(), spec, nop); err != nil {
		t.Fatal(err)
	}
	// Scripts are checked to be constants in fakePS.Run; the values may only
	// appear in the seed ISO, never in script arguments.
	for _, c := range h.ps.calls {
		if strings.Contains(string(c.raw), "Remove-Item C") {
			t.Errorf("untrusted value in %s arguments", c.name)
		}
	}
	for _, id := range []string{"a b", "x;y", "../x", "x'y", ""} {
		if err := h.d.Ensure(context.Background(), linuxSpec(id), nop); err == nil {
			t.Errorf("device id %q accepted", id)
		}
		if err := h.d.Destroy(context.Background(), id); err == nil {
			t.Errorf("destroy of id %q accepted", id)
		}
	}
}

func TestNetworkPolicy(t *testing.T) {
	h := setup(t, qcowImage(t, ""), func(c *Config) { c.AllowPrivate = []string{"192.168.1.53/32"} })
	rules := func(policy string) []aclRule {
		s := linuxSpec("p-" + policy)
		s.NetworkPolicy = policy
		if err := h.d.Ensure(context.Background(), s, nop); err != nil {
			t.Fatal(err)
		}
		acl := h.ps.named("acl")
		var a struct {
			Name  string    `json:"name"`
			Rules []aclRule `json:"rules"`
		}
		acl[len(acl)-1].decode(t, &a)
		if a.Name != "tb-p-"+policy {
			t.Errorf("acl for %s", a.Name)
		}
		return a.Rules
	}
	has := func(rs []aclRule, f func(aclRule) bool) bool {
		for _, r := range rs {
			if f(r) {
				return true
			}
		}
		return false
	}
	off := rules("offline")
	if !has(off, func(r aclRule) bool {
		return r.Action == "Deny" && r.Direction == "Outbound" && r.RemoteIP == "" && r.Protocol == ""
	}) {
		t.Errorf("offline lacks the outbound deny-all: %+v", off)
	}
	if has(off, func(r aclRule) bool { return r.Action == "Allow" && r.Direction == "Outbound" && r.RemotePort != 67 }) {
		t.Errorf("offline allows outbound traffic: %+v", off)
	}
	if !has(off, func(r aclRule) bool { return r.Direction == "Inbound" && r.Protocol == "TCP" && r.Stateful }) {
		t.Errorf("offline must allow replies to inbound connections: %+v", off)
	}
	in := rules("internet")
	for _, n := range privateNets {
		if !has(in, func(r aclRule) bool { return r.Action == "Deny" && r.RemoteIP == n }) {
			t.Errorf("internet does not block %s", n)
		}
	}
	if !has(in, func(r aclRule) bool { return r.Action == "Allow" && r.RemoteIP == "192.168.1.53/32" && r.Weight > 100 }) {
		t.Errorf("allow_private missing or not above the deny rules: %+v", in)
	}
	if !has(in, func(r aclRule) bool {
		return r.Action == "Allow" && r.Direction == "Outbound" && r.RemoteIP == "" && r.Protocol == "" && r.Weight == 1
	}) {
		t.Errorf("internet lacks the final allow: %+v", in)
	}
	s := linuxSpec("bad")
	s.NetworkPolicy = "wat"
	if err := h.d.Ensure(context.Background(), s, nop); err == nil {
		t.Error("unknown policy accepted")
	}
}

func TestHalfCreatedAndForeignVMs(t *testing.T) {
	h := setup(t, qcowImage(t, ""), nil)
	h.ps.vms["tb-half"] = &vmInfo{Name: "tb-half", Notes: encodeNotes(notesMeta{Device: "half"}), State: "Off"}
	if err := h.d.Ensure(context.Background(), linuxSpec("half"), nop); err != nil {
		t.Fatal(err)
	}
	if len(h.ps.named("destroy")) != 1 || len(h.ps.named("create")) != 1 {
		t.Errorf("half-created VM not recreated: %v", h.ps.calls)
	}
	// A VM that merely has a tb- name is never touched.
	h.ps.vms["tb-foreign"] = &vmInfo{Name: "tb-foreign", Notes: "my own VM", State: "Running"}
	if err := h.d.Ensure(context.Background(), linuxSpec("foreign"), nop); err == nil {
		t.Error("Ensure took over a foreign VM")
	}
	if err := h.d.Destroy(context.Background(), "foreign"); err == nil {
		t.Error("Destroy deleted a foreign VM")
	}
	if h.ps.vms["tb-foreign"] == nil {
		t.Error("foreign VM gone")
	}
}

func TestCreateFailureCleansUp(t *testing.T) {
	h := setup(t, qcowImage(t, ""), nil)
	h.ps.fail["acl"] = errors.New("acl boom")
	err := h.d.Ensure(context.Background(), linuxSpec("f1"), nop)
	if err == nil || !strings.Contains(err.Error(), "acl boom") {
		t.Fatalf("err: %v", err)
	}
	if len(h.ps.vms) != 0 {
		t.Error("VM left behind")
	}
}

func TestPowerAndShutdownFallback(t *testing.T) {
	h := setup(t, qcowImage(t, ""), nil)
	spec := linuxSpec("pw")
	if err := h.d.Ensure(context.Background(), spec, nop); err != nil {
		t.Fatal(err)
	}
	spec.Power = agentv1.PowerState_POWER_STATE_STOPPED
	if err := h.d.Ensure(context.Background(), spec, nop); err != nil {
		t.Fatal(err)
	}
	if h.ps.vms["tb-pw"].State != "Off" {
		t.Error("not stopped")
	}
	// Graceful shutdown fails (no integration services): turn off.
	spec.Power = agentv1.PowerState_POWER_STATE_RUNNING
	if err := h.d.Ensure(context.Background(), spec, nop); err != nil {
		t.Fatal(err)
	}
	spec.Power = agentv1.PowerState_POWER_STATE_STOPPED
	failStop := &stopFails{fakePS: h.ps}
	h.d.ps = failStop
	if err := h.d.Ensure(context.Background(), spec, nop); err != nil {
		t.Fatal(err)
	}
	if !failStop.turnedOff || h.ps.vms["tb-pw"].State != "Off" {
		t.Error("fallback to TurnOff missing")
	}
}

type stopFails struct {
	*fakePS
	turnedOff bool
}

func (s *stopFails) Run(ctx context.Context, script string, args any) ([]byte, error) {
	if script == scriptPower {
		raw, _ := json.Marshal(args)
		var a map[string]any
		_ = json.Unmarshal(raw, &a)
		switch a["action"] {
		case "stop":
			return nil, errors.New("shutdown integration service not available")
		case "off":
			s.turnedOff = true
		}
	}
	return s.fakePS.Run(ctx, script, args)
}

func TestListStatusDestroy(t *testing.T) {
	h := setup(t, qcowImage(t, ""), nil)
	if err := h.d.Ensure(context.Background(), linuxSpec("one"), nop); err != nil {
		t.Fatal(err)
	}
	h.ps.vms["tb-other"] = &vmInfo{Name: "tb-other", Notes: "x", State: "Running"}
	h.ps.vms["tb-one"].CPU, h.ps.vms["tb-one"].MemMB, h.ps.vms["tb-one"].FileSize = 50, 900, 3<<30
	l, err := h.d.List(context.Background())
	if err != nil || len(l) != 1 || l[0].DeviceId != "one" {
		t.Fatalf("list: %v %v", l, err)
	}
	s := l[0]
	if s.State != agentv1.DeviceState_DEVICE_STATE_RUNNING || s.InternalIp != "172.20.0.5" || s.MemoryUsedMb != 900 || s.StorageUsedMb != 3072 {
		t.Errorf("status: %+v", s)
	}
	if s.CpuUsedPercent != 12.5 { // 50% of 2 vCPUs on 8 cores
		t.Errorf("cpu share: %v", s.CpuUsedPercent)
	}
	st, err := h.d.Status(context.Background(), "gone")
	if err != nil || st.State != agentv1.DeviceState_DEVICE_STATE_DESTROYED {
		t.Errorf("missing device: %+v %v", st, err)
	}
	if err := h.d.Destroy(context.Background(), "one"); err != nil {
		t.Fatal(err)
	}
	var a struct{ Name, Dir string }
	h.ps.named("destroy")[0].decode(t, &a)
	if a.Name != "tb-one" || a.Dir != filepath.Join(h.root, "vms", "tb-one") {
		t.Errorf("destroy args: %+v", a)
	}
	if h.ps.vms["tb-one"] != nil || len(h.lic.released) != 1 {
		t.Error("VM or license left")
	}
	if err := h.d.Destroy(context.Background(), "one"); err != nil {
		t.Errorf("second destroy: %v", err)
	}
	for state, want := range map[string]agentv1.DeviceState{
		"Off": agentv1.DeviceState_DEVICE_STATE_STOPPED, "Stopping": agentv1.DeviceState_DEVICE_STATE_STOPPING,
		"Starting": agentv1.DeviceState_DEVICE_STATE_PENDING, "Critical": agentv1.DeviceState_DEVICE_STATE_FAILED,
	} {
		if got := h.d.status(&vmInfo{State: state}, "x").State; got != want {
			t.Errorf("%s -> %v, want %v", state, got, want)
		}
	}
}

func TestCapabilities(t *testing.T) {
	h := setup(t, qcowImage(t, ""), nil)
	c := h.d.Capabilities(context.Background())
	if !c.Healthy || c.Name != "hyperv" || !c.Backups || !c.BackupArtifacts || !c.ImageCapture || c.Resize == nil {
		t.Errorf("caps: %+v", c)
	}
	if len(c.NetworkPolicies) != 2 {
		t.Errorf("policies: %v", c.NetworkPolicies)
	}
	h.ps.fail["probe"] = errors.New("Hyper-V module not found")
	if c := h.d.Capabilities(context.Background()); c.Healthy || !strings.Contains(c.Message, "Hyper-V module") {
		t.Errorf("unhealthy caps: %+v", c)
	}
}

func TestNATSwitch(t *testing.T) {
	h := setup(t, qcowImage(t, ""), func(c *Config) { c.Switch, c.NATSubnet = "tossbox", "192.168.252.7/24" })
	if err := h.d.Ensure(context.Background(), linuxSpec("n1"), nop); err != nil {
		t.Fatal(err)
	}
	var a map[string]any
	h.ps.named("switch")[0].decode(t, &a)
	if a["switch"] != "tossbox" || a["subnet"] != "192.168.252.0/24" || a["gateway"] != "192.168.252.1" || a["prefix"] != float64(24) {
		t.Errorf("switch args: %v", a)
	}
}

func TestConfigValidation(t *testing.T) {
	env := driver.Env{DataDir: t.TempDir()}
	for _, c := range []Config{{NATSubnet: "nonsense"}, {NATSubnet: "192.168.1.0/30"}, {AllowPrivate: []string{"host"}}} {
		if _, err := New(env, c, newFakePS(t)); err == nil {
			t.Errorf("config %+v accepted", c)
		}
	}
	if _, err := New(driver.Env{}, Config{}, newFakePS(t)); err == nil {
		t.Error("missing path accepted")
	}
	d, err := New(env, Config{}, newFakePS(t))
	if err != nil || d.cfg.Path != env.DataDir || d.cfg.Switch != "Default Switch" || d.Name() != "hyperv" {
		t.Errorf("defaults: %+v %v", d, err)
	}
}

func TestCapMax(t *testing.T) {
	d := &Driver{cores: 8}
	for _, tc := range []struct {
		pct, vcpus int32
		want       int
	}{{0, 2, 0}, {25, 4, 50}, {10, 8, 10}, {50, 2, 0}, {1, 8, 1}} {
		if got := d.capMax(tc.pct, tc.vcpus); got != tc.want {
			t.Errorf("capMax(%d,%d)=%d want %d", tc.pct, tc.vcpus, got, tc.want)
		}
	}
}

func TestCleanPSError(t *testing.T) {
	x := "#< CLIXML\r\n<Objs><S S=\"Error\">Get-VM : boom_x000D__x000A_</S><S S=\"Error\">at line 1_x000D__x000A_</S></Objs>"
	if got := cleanPSError(x); got != "Get-VM : boom\nat line 1" {
		t.Errorf("clixml: %q", got)
	}
	if got := cleanPSError("  plain \n"); got != "plain" {
		t.Errorf("plain: %q", got)
	}
}
