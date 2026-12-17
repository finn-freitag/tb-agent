package lxc

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/finn-freitag/tb-agent/internal/driver"
	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"gopkg.in/yaml.v3"
)

func vmSpec() *agentv1.DeviceSpec {
	s := spec()
	s.Driver = nameVM
	s.Template.Params = map[string]string{"incus_vm.secureboot": "false", "incus_vm.config.limits.cpu.pin": "x", "incus_vm.config.raw.qemu": "-evil"}
	return s
}

func TestVMBuildCreate(t *testing.T) {
	d := NewVM(driver.Env{}, Config{})
	if d.Name() != "incus-vm" {
		t.Fatal(d.Name())
	}
	b, err := d.buildCreate(vmSpec())
	if err != nil {
		t.Fatal(err)
	}
	if b.Type != "virtual-machine" || b.Source.Alias != "debian/13/cloud" || b.Source.Protocol != "simplestreams" {
		t.Fatalf("%+v", b)
	}
	if b.Config[keyDriver] != "incus-vm" || b.Config["security.secureboot"] != "false" || b.Config["limits.cpu.pin"] != "x" {
		t.Fatalf("%+v", b.Config)
	}
	if _, ok := b.Config["raw.qemu"]; ok {
		t.Error("raw.qemu must not be settable by templates")
	}
	if _, ok := b.Config["security.nesting"]; ok {
		t.Error("container-only config on a VM")
	}
	if _, ok := b.Config["limits.cpu.allowance"]; ok {
		t.Error("cpu allowance is for containers")
	}
	ud := b.Config["cloud-init.user-data"]
	if !strings.Contains(ud, "openssh-server") || strings.Contains(ud, "qemu-guest-agent") {
		t.Errorf("user data:\n%s", ud)
	}
	if b.Devices["root"]["size"] != "10GiB" || len(b.Devices) != 1 {
		t.Fatalf("%+v", b.Devices)
	}
}

func TestVMImportedImage(t *testing.T) {
	d := NewVM(driver.Env{DataDir: t.TempDir()}, Config{})
	s := vmSpec()
	s.Template.Image = &agentv1.ImageSpec{Url: "https://example.org/debian.qcow2", Sha256: "ab"}
	b, err := d.buildCreate(s)
	if err != nil {
		t.Fatal(err)
	}
	if b.Source.Alias != importedAlias(s.Template.Image) || !strings.HasPrefix(b.Source.Alias, "tb-img-") || b.Source.Protocol != "" {
		t.Fatalf("%+v", b.Source)
	}
	if b.Config["security.secureboot"] != "false" {
		t.Error("imported plain images boot without Secure Boot")
	}
	if _, ok := b.Config["cloud-init.user-data"]; ok {
		t.Error("imported images get the seed ISO, not cloud-init.user-data")
	}
	if dev := b.Devices[seedDevice]; dev["type"] != "disk" || dev["source"] != d.seedPath("d1") {
		t.Fatalf("%+v", b.Devices)
	}
	if importedAlias(&agentv1.ImageSpec{Url: "https://example.org/debian.qcow2", Sha256: "cd"}) == b.Source.Alias {
		t.Error("alias must depend on the checksum")
	}
	// The seed is a NoCloud ISO (label cidata) holding the password and keys.
	if err := d.writeSeed(s); err != nil {
		t.Fatal(err)
	}
	iso, err := os.ReadFile(d.seedPath("d1"))
	if err != nil {
		t.Fatal(err)
	}
	if string(iso[0x8001:0x8006]) != "CD001" || !strings.Contains(string(iso), "cidata") && !strings.Contains(string(iso), "CIDATA") {
		t.Error("not a cidata ISO 9660 image")
	}
	if !strings.Contains(string(iso), "ssh-ed25519 AAAA test") {
		t.Error("user-data lacks the ssh key")
	}
	d.removeSeed("d1")
	if _, err := os.Stat(d.seedPath("d1")); !os.IsNotExist(err) {
		t.Error("seed not removed")
	}
	// The lxc driver never imports https images.
	l := New(driver.Env{}, Config{})
	if _, err := l.buildCreate(s); err == nil {
		t.Error("lxc must reject https images")
	}
}

func TestVMOfflineNeedsAgentImage(t *testing.T) {
	d := NewVM(driver.Env{DataDir: t.TempDir()}, Config{})
	s := vmSpec()
	s.Template.Image = &agentv1.ImageSpec{Url: "https://example.org/debian.qcow2"}
	s.NetworkPolicy = "offline"
	f := &fakeIncus{instances: map[string]*instance{}}
	srv := newFakeServer(t, f)
	d.incus = newIncusClient(srv, "default")
	err := d.Ensure(context.Background(), s, func(agentv1.DeviceState, string) {})
	if err == nil || !strings.Contains(err.Error(), "offline") {
		t.Fatalf("err = %v", err)
	}
}

func TestVMConfigAndResize(t *testing.T) {
	d := NewVM(driver.Env{}, Config{})
	if rc := d.ResizeCapabilities(); rc.CpuRamLive || rc.DiskLive || !rc.CpuRam || !rc.Disk {
		t.Fatalf("%+v", rc)
	}
	if rc := New(driver.Env{}, Config{}).ResizeCapabilities(); !rc.CpuRamLive {
		t.Fatal("containers resize live")
	}
	if d.ArtifactBackend(spec()) != "virtual-machine" {
		t.Fatal("backend")
	}
	caps := d.Capabilities(context.Background())
	if caps.Name != "incus-vm" || caps.GpuMode != "" {
		t.Fatalf("%+v", caps)
	}
}

func TestImageMetadata(t *testing.T) {
	b, err := imageMetadata("debian-13", time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	h, err := tr.Next()
	if err != nil || h.Name != "metadata.yaml" {
		t.Fatal(h, err)
	}
	raw, _ := io.ReadAll(tr)
	var m struct {
		Architecture string            `yaml:"architecture"`
		Created      int64             `yaml:"creation_date"`
		Properties   map[string]string `yaml:"properties"`
	}
	if err := yaml.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m.Architecture == "" || m.Created != 1700000000 || m.Properties["requirements.secureboot"] != "false" {
		t.Fatalf("%s", raw)
	}
}

func TestLeaseIP(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /1.0/instances/tb-d1", func(w http.ResponseWriter, r *http.Request) {
		sync200(w, instance{Name: "tb-d1", Status: "Running", Config: map[string]string{"volatile.eth0.hwaddr": "10:66:6A:AA:BB:CC"},
			ExpandedDevices: map[string]map[string]string{"eth0": {"type": "nic", "network": "incusbr0"}, "root": {"type": "disk"}}})
	})
	mux.HandleFunc("GET /1.0/networks/incusbr0/leases", func(w http.ResponseWriter, r *http.Request) {
		sync200(w, []lease{{Address: "fd42::5", Hwaddr: "10:66:6a:aa:bb:cc"}, {Address: "10.0.0.5", Hwaddr: "10:66:6a:aa:bb:cc"}, {Address: "10.0.0.9", Hwaddr: "10:66:6a:00:00:01"}})
	})
	srv := newFakeServerMux(t, mux)
	d := NewVM(driver.Env{}, Config{})
	d.incus = newIncusClient(srv, "default")
	if ip := d.leaseIP(context.Background(), "tb-d1"); ip != "10.0.0.5" {
		t.Fatalf("ip = %q", ip)
	}
}

var _ = json.Marshal

// newFakeServer serves a fakeIncus on a unix socket and returns its path.
func newFakeServer(t *testing.T, f *fakeIncus) string {
	return newFakeServerMux(t, f.handler(t))
}

func newFakeServerMux(t *testing.T, h http.Handler) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "incus.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip(err)
	}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h}}
	srv.Start()
	t.Cleanup(srv.Close)
	return sock
}

func TestWaitRetriesOnServerTimeout(t *testing.T) {
	var calls int
	mux := http.NewServeMux()
	mux.HandleFunc("GET /1.0/operations/op9/wait", func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(500)
			json.NewEncoder(w).Encode(map[string]any{"type": "error", "error": "context deadline exceeded", "error_code": 500})
			return
		}
		sync200(w, map[string]any{"status": "Success", "status_code": 200})
	})
	c := newIncusClient(newFakeServerMux(t, mux), "default")
	if err := c.wait(context.Background(), &response{Type: "async", Operation: "/1.0/operations/op9"}); err != nil || calls != 2 {
		t.Fatalf("err %v calls %d", err, calls)
	}
}
