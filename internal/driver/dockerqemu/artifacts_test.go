package dockerqemu

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"net/http/httptest"

	"github.com/finn-freitag/tb-agent/internal/cloudinit"
	"github.com/finn-freitag/tb-agent/internal/dockerapi"
	"github.com/finn-freitag/tb-agent/internal/driver"
)

func TestBackupArtifactRoundTripAndResize(t *testing.T) {
	fd := &fakeDocker{containers: map[string]*dockerapi.ContainerInfo{}}
	srv := httptest.NewServer(fd.handler())
	defer srv.Close()
	dir := t.TempDir()
	img := filepath.Join(dir, "src.qcow2")
	os.WriteFile(img, []byte("QFI\xfbdisk") /* qcow2 magic */, 0o600)
	d := New(driver.Env{DataDir: dir, Images: fakeImages{img}, Licenses: &fakeLicenses{}}, Config{KVMDevice: img})
	d.docker = dockerapi.NewWithHTTPClient(srv.URL, srv.Client())
	d.seedISO = func(ctx context.Context, path string, seed cloudinit.Seed) error {
		return os.WriteFile(path, seed.UserData, 0o600)
	}
	ctx := context.Background()
	report := func(agentv1.DeviceState, string) {}
	progress := func(string) {}

	lin := &agentv1.DeviceSpec{DeviceId: "d1", Hostname: "deb", Power: agentv1.PowerState_POWER_STATE_RUNNING,
		Template:  &agentv1.TemplateSpec{Family: "linux", GuestProfile: "cloud-init", DefaultUser: "tossbox", Image: &agentv1.ImageSpec{Url: "https://x/deb.qcow2", Format: "qcow2"}},
		Resources: &agentv1.Resources{Vcpus: 1, RamMb: 1024}}
	if err := d.Ensure(ctx, lin, report); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "devices", "d1", "storage", "state"), []byte("v1"), 0o600)
	b := driver.Backup{ID: "b1", Dir: filepath.Join(t.TempDir(), "data")}
	os.MkdirAll(b.Dir, 0o700)
	if _, err := d.CreateBackup(ctx, lin, b, progress); err != nil {
		t.Fatal(err)
	}
	exp, err := d.ExportBackup(ctx, lin, b, t.TempDir(), progress)
	if err != nil || exp.Dir != b.Dir {
		t.Fatal(exp, err)
	}

	// Import into a new device: no image fetch, no seed, container created.
	n := &agentv1.DeviceSpec{DeviceId: "d2", Hostname: "deb2", Template: lin.Template, Resources: &agentv1.Resources{Vcpus: 2, RamMb: 2048}}
	d.env.Images = nil // must not be used
	d.seedISO = func(context.Context, string, cloudinit.Seed) error {
		t.Fatal("seed built for a restored device")
		return nil
	}
	if err := d.ImportBackup(ctx, n, b.Dir, &agentv1.ArtifactInfo{}, progress); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "devices", "d2", "storage", "state")); string(got) != "v1" {
		t.Fatalf("state %q", got)
	}
	if _, ok := fd.containers["tb-d2"]; !ok || envOf(fd.created.Env, "CPU_CORES") != "2" {
		t.Fatalf("container not created from spec: %v", fd.created.Env)
	}
	r, err := d.AppliedResources(ctx, "d2")
	if err != nil || r.GetVcpus() != 2 || r.GetRamMb() != 2048 {
		t.Fatal(r, err)
	}
	// Resize (stopped): container recreated with new values.
	n.Resources.RamMb = 4096
	if err := d.Resize(ctx, n, driver.ResizeRequest{CPURAM: true}); err != nil {
		t.Fatal(err)
	}
	if r, _ := d.AppliedResources(ctx, "d2"); r.GetRamMb() != 4096 || envOf(fd.created.Env, "RAM_SIZE") != "4G" {
		t.Fatal(r, fd.created.Env)
	}
	if err := d.Resize(ctx, n, driver.ResizeRequest{CPURAM: true, Live: true}); err == nil {
		t.Fatal("live resize accepted")
	}
}
