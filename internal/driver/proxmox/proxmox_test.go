package proxmox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"gopkg.in/yaml.v3"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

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

func fingerprint(srv *httptest.Server) string {
	h := sha256.Sum256(srv.Certificate().Raw)
	return hex.EncodeToString(h[:])
}

type harness struct {
	f   *fakePVE
	d   *Driver
	lic *fakLic
}

type fakLic = fakeLicenses

func setup(t *testing.T, mod func(*Config)) *harness {
	t.Helper()
	f, srv := newFakePVE(t)
	img := filepath.Join(t.TempDir(), "win.qcow2")
	if err := os.WriteFile(img, append([]byte("QFI\xfb\x00\x00\x00\x03"), make([]byte, 1024)...), 0o600); err != nil {
		t.Fatal(err)
	}
	lic := &fakeLicenses{}
	c := Config{
		APIURL: srv.URL, TokenID: "tossbox@pve!agent", TokenSecret: "s3cret", TLSFingerprint: fingerprint(srv),
		Nodes: []string{"pve1", "pve2"}, BackupStorage: "backup",
	}
	if mod != nil {
		mod(&c)
	}
	d, err := New(driver.Env{NodeName: "node1", Images: fakeImages{img}, Licenses: lic}, c)
	if err != nil {
		t.Fatal(err)
	}
	return &harness{f: f, d: d, lic: lic}
}

func linuxSpec(id string) *agentv1.DeviceSpec {
	return &agentv1.DeviceSpec{
		DeviceId: id, Hostname: "box1", Power: agentv1.PowerState_POWER_STATE_RUNNING,
		Template: &agentv1.TemplateSpec{
			Id: "debian-13", Family: "linux", GuestProfile: "cloud-init", DefaultUser: "tossbox",
			Image: &agentv1.ImageSpec{Url: "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2", Format: "qcow2", Sha256: strings.Repeat("ab", 32)},
		},
		Resources:         &agentv1.Resources{Vcpus: 2, RamMb: 2048, StorageGb: 20, CpuCapPercent: 50},
		SshAuthorizedKeys: []string{"ssh-ed25519 AAAA test@x"},
		Services:          []*agentv1.ServiceSpec{{Name: "ssh", Username: "tossbox", Password: "pw-123456"}},
	}
}

func nop(agentv1.DeviceState, string) {}

func (h *harness) vm(t *testing.T) *fakeVM {
	t.Helper()
	h.f.mu.Lock()
	defer h.f.mu.Unlock()
	if len(h.f.vms) != 1 {
		t.Fatalf("want 1 VM, have %d", len(h.f.vms))
	}
	for _, v := range h.f.vms {
		return v
	}
	return nil
}

func TestEnsureCreatesLinuxVM(t *testing.T) {
	h := setup(t, nil)
	ctx := context.Background()
	spec := linuxSpec("dev1")
	if err := h.d.Ensure(ctx, spec, nop); err != nil {
		t.Fatal(err)
	}
	v := h.vm(t)
	if v.node != "pve2" || v.vmid != 90000 {
		t.Fatalf("placed on %s/%d, want pve2/90000 (most free memory, first VMID)", v.node, v.vmid)
	}
	dl := h.f.lastForm("POST /nodes/pve2/storage/local/download-url")
	if dl.Get("content") != "import" || !strings.HasSuffix(dl.Get("filename"), ".qcow2") || dl.Get("checksum-algorithm") != "sha256" || dl.Get("checksum") != strings.Repeat("ab", 32) {
		t.Fatalf("download-url form: %v", dl)
	}
	cf := h.f.lastForm("POST /nodes/pve2/qemu")
	checks := map[string]string{
		"name": "tb-dev1", "ostype": "l26", "cores": "2", "memory": "2048", "cpulimit": "4.00", "cpu": "host",
		"agent": "enabled=1", "boot": "order=scsi0", "net0": "virtio,bridge=vmbr0,firewall=1",
		"ide2": "local:iso/tb-dev1-cidata.iso,media=cdrom", "tags": "tossbox;tb-provisioning", "serial0": "socket",
	}
	for k, want := range checks {
		if got := cf.Get(k); got != want {
			t.Errorf("create %s = %q, want %q", k, got, want)
		}
	}
	if !strings.HasPrefix(cf.Get("scsi0"), "local-lvm:0,import-from=local:import/tb-base-") || cf.Get("bios") != "" || cf.Get("tpmstate0") != "" {
		t.Errorf("disk/firmware: scsi0=%q bios=%q", cf.Get("scsi0"), cf.Get("bios"))
	}
	if v.config["tags"] != "tossbox" {
		t.Errorf("provisioning tag not removed: %q", v.config["tags"])
	}
	if !strings.Contains(v.config["scsi0"], "size=20G") {
		t.Errorf("disk not grown: %q", v.config["scsi0"])
	}
	seed := string(h.f.uploads["local:iso/tb-dev1-cidata.iso"])
	if !strings.Contains(seed, "pw-123456") || !strings.Contains(seed, "ssh-ed25519 AAAA test@x") {
		t.Error("seed ISO lacks password or SSH key")
	}
	if v.fwOpts.Get("enable") != "1" || v.fwOpts.Get("policy_out") != "ACCEPT" || v.fwOpts.Get("dhcp") != "0" {
		t.Errorf("firewall options %v", v.fwOpts)
	}
	// DHCP (broadcast only), DNS, private ranges (incl. fe80::/10), all IPv6.
	if len(v.fwRules) != 2+len(privateNets)+1 || v.fwRules[1].Get("macro") != "DNS" || v.fwRules[2].Get("action") != "DROP" || v.fwRules[2].Get("dest") != "10.0.0.0/8" || v.fwRules[2].Get("pos") != "2" {
		t.Errorf("firewall rules %v", v.fwRules)
	}
	if v.status != "running" {
		t.Fatal("VM not started")
	}

	// Idempotent.
	if err := h.d.Ensure(ctx, spec, nop); err != nil {
		t.Fatal(err)
	}
	if n := h.f.count("POST /nodes/pve2/qemu"); n != 1 {
		t.Fatalf("created %d times", n)
	}
	// Base image cached: a second device doesn't download again.
	if err := h.d.Ensure(ctx, linuxSpec("dev2"), nop); err != nil {
		t.Fatal(err)
	}
	if n := h.f.count("POST /nodes/pve2/storage/local/download-url"); n != 1 {
		t.Fatalf("downloaded %d times", n)
	}

	// Status: IP via the guest agent, usage.
	st, err := h.d.Status(ctx, "dev1")
	if err != nil || st.State != agentv1.DeviceState_DEVICE_STATE_RUNNING || st.InternalIp != "" {
		t.Fatalf("status before agent: %v %v", st, err)
	}
	h.f.mu.Lock()
	v.ip = "192.168.10.50"
	h.f.mu.Unlock()
	st, _ = h.d.Status(ctx, "dev1")
	if st.InternalIp != "192.168.10.50" || st.MemoryUsedMb != 512 || st.CpuUsedPercent != 12.5 {
		t.Fatalf("status: %v", st)
	}

	// Stop.
	spec.Power = agentv1.PowerState_POWER_STATE_STOPPED
	if err := h.d.Ensure(ctx, spec, nop); err != nil {
		t.Fatal(err)
	}
	if h.f.count("POST /nodes/pve2/qemu/90000/status/shutdown") != 1 {
		t.Fatal("no shutdown")
	}
	if sf := h.f.lastForm("POST /nodes/pve2/qemu/90000/status/shutdown"); sf.Get("forceStop") != "1" {
		t.Fatalf("shutdown form %v", sf)
	}
	st, _ = h.d.Status(ctx, "dev1")
	if st.State != agentv1.DeviceState_DEVICE_STATE_STOPPED {
		t.Fatalf("state %v", st.State)
	}

	// Destroy: VM and seed gone, license released, idempotent.
	if err := h.d.Destroy(ctx, "dev1"); err != nil {
		t.Fatal(err)
	}
	if df := h.f.count("DELETE /nodes/pve2/qemu/90000"); df != 1 {
		t.Fatalf("delete calls %d", df)
	}
	if _, ok := h.f.volumes["local"]["local:iso/tb-dev1-cidata.iso"]; ok {
		t.Fatal("seed ISO not deleted")
	}
	if err := h.d.Destroy(ctx, "dev1"); err != nil {
		t.Fatal(err)
	}
	st, _ = h.d.Status(ctx, "dev1")
	if st.State != agentv1.DeviceState_DEVICE_STATE_DESTROYED {
		t.Fatalf("state after destroy %v", st.State)
	}
	if len(h.lic.released) != 2 {
		t.Fatalf("released %v", h.lic.released)
	}
}

func TestOfflinePolicy(t *testing.T) {
	h := setup(t, nil)
	ctx := context.Background()
	spec := linuxSpec("off1")
	spec.NetworkPolicy = "offline"
	h.f.dcFW = false
	if err := h.d.Ensure(ctx, spec, nop); err == nil || !strings.Contains(err.Error(), "firewall") {
		t.Fatalf("offline without datacenter firewall: %v", err)
	}
	if caps := h.d.Capabilities(ctx); len(caps.NetworkPolicies) != 1 || !caps.Healthy {
		t.Fatalf("caps without dc firewall: %v", caps)
	}
	h.f.dcFW = true
	if caps := h.d.Capabilities(ctx); len(caps.NetworkPolicies) != 2 || !caps.Healthy || caps.Message != "" {
		t.Fatalf("caps: %v", caps)
	}
	if err := h.d.Ensure(ctx, spec, nop); err != nil {
		t.Fatal(err)
	}
	v := h.vm(t)
	// Offline: the only outbound exception is the DHCPv4 client talking to
	// the broadcast address; the firewall's own "dhcp" option (UDP 67/68 to
	// any address) stays off.
	if v.fwOpts.Get("policy_out") != "DROP" || v.fwOpts.Get("dhcp") != "0" || len(v.fwRules) != 1 {
		t.Fatalf("offline firewall: %v %v", v.fwOpts, v.fwRules)
	}
	r := v.fwRules[0]
	if r.Get("action") != "ACCEPT" || r.Get("type") != "out" || r.Get("proto") != "udp" || r.Get("sport") != "68" || r.Get("dport") != "67" || r.Get("dest") != "255.255.255.255" {
		t.Fatalf("offline DHCP rule: %v", r)
	}
}

func TestWindowsUploadsLocalImage(t *testing.T) {
	h := setup(t, nil)
	ctx := context.Background()
	spec := &agentv1.DeviceSpec{
		DeviceId: "win1", Hostname: "win1", Power: agentv1.PowerState_POWER_STATE_STOPPED,
		Template: &agentv1.TemplateSpec{Id: "windows-11-pro", Family: "windows", GuestProfile: "cloudbase-init", DefaultUser: "tossbox",
			Image: &agentv1.ImageSpec{Url: "local:windows-11-pro.qcow2", Format: "qcow2"}, Params: map[string]string{"secure_boot": "false", "net_model": "e1000e"}},
		Resources: &agentv1.Resources{Vcpus: 4, RamMb: 8192, StorageGb: 64},
		License:   &agentv1.LicenseSpec{Mode: agentv1.LicenseMode_LICENSE_MODE_USER_KEY, UserKey: "AAAAA-BBBBB"},
		Services:  []*agentv1.ServiceSpec{{Name: "rdp", Password: "Pw-1234!"}},
	}
	if err := h.d.Ensure(ctx, spec, nop); err != nil {
		t.Fatal(err)
	}
	if h.f.count("POST /nodes/pve2/storage/local/download-url") != 0 {
		t.Fatal("local: image must be uploaded, not downloaded by PVE")
	}
	var base string
	for vol := range h.f.uploads {
		if strings.Contains(vol, ":import/tb-base-") {
			base = vol
		}
	}
	if !strings.HasSuffix(base, ".qcow2") {
		t.Fatalf("uploaded base %q", base)
	}
	cf := h.f.lastForm("POST /nodes/pve2/qemu")
	for k, want := range map[string]string{"ostype": "win11", "bios": "ovmf", "efidisk0": "local-lvm:1,efitype=4m,pre-enrolled-keys=0", "tpmstate0": "local-lvm:1,version=v2.0", "net0": "e1000e,bridge=vmbr0,firewall=1"} {
		if cf.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, cf.Get(k), want)
		}
	}
	if cf.Get("serial0") != "" {
		t.Error("no serial console for Windows")
	}
	seed := string(h.f.uploads["local:iso/tb-win1-cidata.iso"])
	if !strings.Contains(seed, "#ps1_sysnative") || !strings.Contains(seed, "AAAAA-BBBBB") {
		t.Error("cloudbase-init seed missing")
	}
	if h.vm(t).status != "stopped" {
		t.Fatal("spec says stopped")
	}
}

func TestPVECloudInitDrive(t *testing.T) {
	h := setup(t, func(c *Config) { c.CloudInit = "pve"; c.Firewall = new(bool) })
	if err := h.d.Ensure(context.Background(), linuxSpec("ci1"), nop); err != nil {
		t.Fatal(err)
	}
	cf := h.f.lastForm("POST /nodes/pve2/qemu")
	if cf.Get("ide2") != "local-lvm:cloudinit" || cf.Get("ciuser") != "tossbox" || cf.Get("cipassword") != "pw-123456" ||
		cf.Get("sshkeys") != "ssh-ed25519%20AAAA%20test%40x" || cf.Get("ipconfig0") != "ip=dhcp,ip6=auto" || cf.Get("net0") != "virtio,bridge=vmbr0" {
		t.Fatalf("cloud-init drive params: %v", cf)
	}
	if len(h.f.uploads) != 0 {
		t.Fatal("no seed ISO expected")
	}
	if h.vm(t).fwOpts != nil {
		t.Fatal("firewall disabled in config")
	}
}

func TestListOnlyTossboxVMs(t *testing.T) {
	h := setup(t, nil)
	ctx := context.Background()
	if err := h.d.Ensure(ctx, linuxSpec("dev1"), nop); err != nil {
		t.Fatal(err)
	}
	h.f.mu.Lock()
	h.f.vms[100] = &fakeVM{node: "pve1", vmid: 100, status: "running", config: map[string]string{"name": "tb-foreign", "tags": "prod"}}
	h.f.vms[95000] = &fakeVM{node: "pve1", vmid: 95000, status: "running", config: map[string]string{"name": "homeassistant", "tags": "tossbox"}}
	h.f.vms[101] = &fakeVM{node: "pve1", vmid: 101, status: "running", config: map[string]string{"name": "tb-low", "tags": "tossbox"}}
	h.f.mu.Unlock()
	h.d.invalidate()
	list, err := h.d.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].DeviceId != "dev1" {
		t.Fatalf("list: %v", list)
	}
	// Destroy of an unknown device never touches foreign VMs.
	if err := h.d.Destroy(ctx, "foreign"); err != nil {
		t.Fatal(err)
	}
	if len(h.f.vms) != 4 {
		t.Fatal("foreign VM deleted")
	}
}

func TestHalfCreatedVMIsRecreated(t *testing.T) {
	h := setup(t, nil)
	h.f.mu.Lock()
	h.f.vms[90000] = &fakeVM{node: "pve1", vmid: 90000, status: "stopped", config: map[string]string{"name": "tb-dev1", "tags": "tossbox;tb-provisioning"}}
	h.f.mu.Unlock()
	if err := h.d.Ensure(context.Background(), linuxSpec("dev1"), nop); err != nil {
		t.Fatal(err)
	}
	if h.f.count("DELETE /nodes/pve1/qemu/90000") != 1 {
		t.Fatal("half-created VM not removed")
	}
	if v := h.vm(t); v.config["tags"] != "tossbox" || v.status != "running" {
		t.Fatalf("recreated VM: %v", v.config)
	}
}

func TestCreateFailureCleansUp(t *testing.T) {
	h := setup(t, nil)
	h.f.failTasks["resize"] = "storage full"
	if err := h.d.Ensure(context.Background(), linuxSpec("dev1"), nop); err == nil || !strings.Contains(err.Error(), "storage full") {
		t.Fatalf("err %v", err)
	}
	if len(h.f.vms) != 0 {
		t.Fatal("VM left behind")
	}
}

func TestPasswordResizeBackup(t *testing.T) {
	h := setup(t, nil)
	ctx := context.Background()
	spec := linuxSpec("dev1")
	if err := h.d.Ensure(ctx, spec, nop); err != nil {
		t.Fatal(err)
	}
	v := h.vm(t)

	spec.Services[0].Password = "new-pass"
	if err := h.d.SetPassword(ctx, spec); err != nil {
		t.Fatal(err)
	}
	if v.pw["tossbox"] != "new-pass" {
		t.Fatalf("password %v", v.pw)
	}

	// Resize: applied resources, live CPU refused, disk grows live.
	r, err := h.d.AppliedResources(ctx, "dev1")
	if err != nil || r.Vcpus != 2 || r.RamMb != 2048 || r.StorageGb != 20 || r.CpuCapPercent != 50 {
		t.Fatalf("applied %v %v", r, err)
	}
	spec.Resources = &agentv1.Resources{Vcpus: 4, RamMb: 4096, StorageGb: 30}
	if err := h.d.Resize(ctx, spec, driver.ResizeRequest{CPURAM: true, Live: true}); err == nil {
		t.Fatal("live cpu resize must fail")
	}
	if err := h.d.Resize(ctx, spec, driver.ResizeRequest{Disk: true, Live: true}); err != nil {
		t.Fatal(err)
	}
	if err := h.d.Resize(ctx, spec, driver.ResizeRequest{CPURAM: true}); err != nil {
		t.Fatal(err)
	}
	r, _ = h.d.AppliedResources(ctx, "dev1")
	if r.Vcpus != 4 || r.RamMb != 4096 || r.StorageGb != 30 || r.CpuCapPercent != 0 {
		t.Fatalf("after resize %v", r)
	}
	spec.Resources.StorageGb = 10 // never shrinks
	if err := h.d.Resize(ctx, spec, driver.ResizeRequest{Disk: true}); err != nil {
		t.Fatal(err)
	}

	// Backups.
	if !h.d.BackupsSupported() {
		t.Fatal("backups configured")
	}
	b := driver.Backup{ID: "b1", Dir: t.TempDir()}
	size, err := h.d.CreateBackup(ctx, spec, b, func(string) {})
	if err != nil || size != 123<<20 {
		t.Fatalf("backup %d %v", size, err)
	}
	vz := h.f.lastForm("POST /nodes/pve2/vzdump")
	if vz.Get("mode") != "snapshot" || vz.Get("storage") != "backup" || vz.Get("vmid") != "90000" {
		t.Fatalf("vzdump %v", vz)
	}
	b2 := driver.Backup{ID: "b2", Dir: t.TempDir()}
	if _, err := h.d.CreateBackup(ctx, spec, b2, func(string) {}); err != nil {
		t.Fatal(err)
	}
	ref1, _ := readRef(b)
	ref2, _ := readRef(b2)
	if ref1.VolID == ref2.VolID {
		t.Fatal("second backup must reference the new archive")
	}
	if err := h.d.RestoreBackup(ctx, spec, b, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if v.status != "stopped" || v.config["restored-from"] != ref1.VolID {
		t.Fatalf("restore: %v %v", v.status, v.config["restored-from"])
	}
	if rf := h.f.lastForm("POST /nodes/pve2/qemu"); rf.Get("force") != "1" || rf.Get("storage") != "local-lvm" {
		t.Fatalf("restore form %v", rf)
	}
	if err := h.d.DeleteBackup(ctx, "dev1", b); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.f.volumes["backup"][ref1.VolID]; ok {
		t.Fatal("archive not deleted")
	}
	if err := h.d.DeleteBackup(ctx, "dev1", b); err != nil {
		t.Fatal("deleting twice must succeed:", err)
	}
	if err := h.d.DeleteBackup(ctx, "dev1", driver.Backup{ID: "x", Dir: t.TempDir()}); err != nil {
		t.Fatal(err)
	}
}

func TestTLSPinAndAuth(t *testing.T) {
	_, srv := newFakePVE(t)
	ctx := context.Background()
	d, err := New(driver.Env{}, Config{APIURL: srv.URL, TokenID: "tossbox@pve!agent", TokenSecret: "s3cret", TLSFingerprint: strings.Repeat("00", 32), Nodes: []string{"pve1"}})
	if err != nil {
		t.Fatal(err)
	}
	if caps := d.Capabilities(ctx); caps.Healthy || !strings.Contains(caps.Message, "fingerprint") {
		t.Fatalf("pin mismatch must fail: %v", caps)
	}
	d, _ = New(driver.Env{}, Config{APIURL: srv.URL, TokenID: "tossbox@pve!agent", TokenSecret: "wrong", TLSFingerprint: fingerprint(srv), Nodes: []string{"pve1"}})
	if caps := d.Capabilities(ctx); caps.Healthy || !strings.Contains(caps.Message, "401") || strings.Contains(caps.Message, "wrong") {
		t.Fatalf("bad token: %v", caps)
	}
	// No pin and no CA: the self-signed certificate is rejected.
	d, _ = New(driver.Env{}, Config{APIURL: srv.URL, TokenID: "tossbox@pve!agent", TokenSecret: "s3cret", Nodes: []string{"pve1"}})
	if caps := d.Capabilities(ctx); caps.Healthy {
		t.Fatal("unverified certificate accepted")
	}
}

func TestConfigValidation(t *testing.T) {
	cases := map[string]Config{
		"no url":   {TokenID: "a@pve!b", TokenSecret: "x", Nodes: []string{"n"}},
		"http":     {APIURL: "http://pve:8006", TokenID: "a@pve!b", TokenSecret: "x", Nodes: []string{"n"}},
		"no nodes": {APIURL: "https://pve:8006", TokenID: "a@pve!b", TokenSecret: "x"},
		"token id": {APIURL: "https://pve:8006", TokenID: "root", TokenSecret: "x", Nodes: []string{"n"}},
		"secret":   {APIURL: "https://pve:8006", TokenID: "a@pve!b", Nodes: []string{"n"}},
		"pin":      {APIURL: "https://pve:8006", TokenID: "a@pve!b", TokenSecret: "x", Nodes: []string{"n"}, TLSFingerprint: "abc"},
		"bad node": {APIURL: "https://pve:8006", TokenID: "a@pve!b", TokenSecret: "x", Nodes: []string{"n/../x"}},
		"range":    {APIURL: "https://pve:8006", TokenID: "a@pve!b", TokenSecret: "x", Nodes: []string{"n"}, VMIDMin: 50, VMIDMax: 60},
		"cidr":     {APIURL: "https://pve:8006", TokenID: "a@pve!b", TokenSecret: "x", Nodes: []string{"n"}, AllowPrivate: []string{"lan"}},
		"deny":     {APIURL: "https://pve:8006", TokenID: "a@pve!b", TokenSecret: "x", Nodes: []string{"n"}, DenyNets: []string{"lan"}},
	}
	for name, c := range cases {
		if _, err := New(driver.Env{}, c); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	secret := filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(secret, []byte("s3cret\n"), 0o600)
	var node yaml.Node
	_ = yaml.Unmarshal([]byte("api_url: https://pve:8006\ntoken_id: a@pve!b\ntoken_secret_file: "+secret+"\nnodes: [pve1]\n"), &node)
	d, err := driver.New("proxmox", driver.Env{}, node.Content[0])
	if err != nil {
		t.Fatal(err)
	}
	if d.(*Driver).api.auth != "PVEAPIToken=a@pve!b=s3cret" || d.(*Driver).api.base != "https://pve:8006/api2/json" {
		t.Fatalf("client %+v", d.(*Driver).api)
	}
}

func TestHelpers(t *testing.T) {
	for in, want := range map[string]float64{"local-lvm:vm-1-disk-0,size=32G": 32, "x,size=512M": 0.5, "size=1T": 1024, "x": 0} {
		if got := diskSizeGB(in); got != want {
			t.Errorf("diskSizeGB(%q) = %v", in, got)
		}
	}
	if cpuLimit(25, 8) != "2.00" || cpuLimit(0, 8) != "" || cpuLimit(100, 8) != "" {
		t.Error("cpuLimit")
	}
	if _, ok := directDownload(&agentv1.ImageSpec{Url: "https://x/y.qcow2.xz", Format: "qcow2"}); ok {
		t.Error("compressed images must go through the agent")
	}
	if f, ok := directDownload(&agentv1.ImageSpec{Url: "https://x/noble.img", Format: "qcow2"}); !ok || f != "qcow2" {
		t.Error("qcow2 .img")
	}
}
