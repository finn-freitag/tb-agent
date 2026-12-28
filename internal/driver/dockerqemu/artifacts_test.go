package dockerqemu

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	writeQcow2(t, img, "")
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

// writeQcow2 writes a small self-contained qcow2 image (or, with backing
// set, one that names that file as its backing file).
func writeQcow2(t *testing.T, path, backing string) {
	t.Helper()
	if qi, err := exec.LookPath("qemu-img"); err == nil {
		args := []string{"create", "-q", "-f", "qcow2"}
		if backing != "" {
			args = append(args, "-b", backing, "-F", "raw")
		}
		args = append(args, path, "1M")
		if out, err := exec.Command(qi, args...).CombinedOutput(); err != nil {
			t.Fatalf("qemu-img: %v: %s", err, out)
		}
		return
	}
	b := make([]byte, 4096)
	copy(b, "QFI\xfb")
	binary.BigEndian.PutUint32(b[4:], 3)
	binary.BigEndian.PutUint64(b[24:], 1<<20)
	binary.BigEndian.PutUint32(b[100:], 104)
	if backing != "" {
		binary.BigEndian.PutUint64(b[8:], 512)
		binary.BigEndian.PutUint32(b[16:], uint32(len(backing)))
		copy(b[512:], backing)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCaptureTreatsRawBootDiskAsRaw(t *testing.T) {
	qi, err := exec.LookPath("qemu-img")
	if err != nil {
		t.Skip("qemu-img not installed")
	}
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	os.WriteFile(secret, []byte("TOP-SECRET-HOST-FILE"), 0o600)
	hdr := filepath.Join(dir, "hdr.qcow2")
	writeQcow2(t, hdr, secret)
	guest, _ := os.ReadFile(hdr)
	disk := make([]byte, 1<<20)
	copy(disk, guest)
	// A raw boot disk (boot.img) whose content starts with a qcow2 header.
	bdir := t.TempDir()
	os.MkdirAll(filepath.Join(bdir, "files"), 0o700)
	os.WriteFile(filepath.Join(bdir, "files", "boot.img"), disk, 0o600)
	d := New(driver.Env{DataDir: dir}, Config{})
	staging := t.TempDir()
	spec := &agentv1.DeviceSpec{DeviceId: "d1", Template: &agentv1.TemplateSpec{Family: "linux"}}
	out, err := d.CaptureImage(context.Background(), spec, driver.ImageCapture{Staging: staging, Backup: &driver.Backup{ID: "b", Dir: bdir}}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	back := filepath.Join(dir, "back.raw")
	if o, err := exec.Command(qi, "convert", "-f", "qcow2", "-O", "raw", out.Path, back).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, o)
	}
	got, _ := os.ReadFile(back)
	if !bytes.Equal(got, disk) || bytes.Contains(got, []byte("TOP-SECRET")) {
		t.Fatal("the capture is not the guest's raw bytes")
	}
}

func TestImportRefusesBackingFile(t *testing.T) {
	dir := t.TempDir()
	bdir := t.TempDir()
	os.MkdirAll(filepath.Join(bdir, "files"), 0o700)
	writeQcow2(t, filepath.Join(bdir, "files", "boot.qcow2"), "/etc/hostname")
	d := New(driver.Env{DataDir: dir}, Config{})
	spec := &agentv1.DeviceSpec{DeviceId: "d1", Template: &agentv1.TemplateSpec{Family: "linux"}}
	err := d.ImportBackup(context.Background(), spec, bdir, nil, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "backing file") {
		t.Fatalf("import: %v", err)
	}
	// Capturing the same (artifact-derived) backup is refused as well.
	_, err = d.CaptureImage(context.Background(), spec, driver.ImageCapture{Staging: t.TempDir(), Backup: &driver.Backup{ID: "b", Dir: bdir}}, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "backing file") {
		t.Fatalf("capture: %v", err)
	}
}

// Cloud images are often qcow2 files named *.img: the device's boot disk is
// then boot.qcow2, and a restore into a new device must find it.
func TestImportIntoNewDeviceKeepsBootDiskExtension(t *testing.T) {
	fd := &fakeDocker{containers: map[string]*dockerapi.ContainerInfo{}}
	srv := httptest.NewServer(fd.handler())
	defer srv.Close()
	dir := t.TempDir()
	bdir := t.TempDir()
	os.MkdirAll(filepath.Join(bdir, "files", "storage"), 0o700)
	writeQcow2(t, filepath.Join(bdir, "files", "boot.qcow2"), "")
	d := New(driver.Env{DataDir: dir}, Config{})
	d.docker = dockerapi.NewWithHTTPClient(srv.URL, srv.Client())
	spec := &agentv1.DeviceSpec{DeviceId: "d1", Resources: &agentv1.Resources{Vcpus: 1, RamMb: 1024},
		Template: &agentv1.TemplateSpec{Family: "linux", GuestProfile: "cloud-init",
			Image:  &agentv1.ImageSpec{Url: "docker://qemux/qemu:latest", Format: "container"},
			Params: map[string]string{"docker_qemu.boot_image": "https://x/noble-server-cloudimg-amd64.img"}}}
	if err := d.ImportBackup(context.Background(), spec, bdir, &agentv1.ArtifactInfo{}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	binds := strings.Join(fd.created.HostConfig.Binds, " ")
	if !strings.Contains(binds, "boot.qcow2:/boot.qcow2") || strings.Contains(binds, "boot.img") {
		t.Fatalf("binds: %s", binds)
	}
}
