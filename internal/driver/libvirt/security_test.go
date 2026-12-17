package libvirt

import (
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	golibvirt "github.com/digitalocean/go-libvirt"
	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

// evilQcow2 writes a qcow2 file whose header names backing as its backing
// file: real qemu-img if installed, a hand-made header otherwise.
func evilQcow2(t *testing.T, path, backing string) {
	t.Helper()
	if _, err := exec.LookPath("qemu-img"); err == nil {
		if out, err := exec.Command("qemu-img", "create", "-f", "qcow2", "-b", backing, "-F", "raw", path).CombinedOutput(); err != nil {
			t.Fatalf("qemu-img: %v: %s", err, out)
		}
		return
	}
	b := make([]byte, 4096)
	copy(b, "QFI\xfb")
	binary.BigEndian.PutUint32(b[4:], 3)
	binary.BigEndian.PutUint64(b[8:], 512)
	binary.BigEndian.PutUint32(b[16:], uint32(len(backing)))
	binary.BigEndian.PutUint64(b[24:], 1<<20)
	binary.BigEndian.PutUint32(b[100:], 104)
	copy(b[512:], backing)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func backupDirWith(t *testing.T, backing string, meta *vmMeta) string {
	dir := t.TempDir()
	evilQcow2(t, filepath.Join(dir, backupDisk), backing)
	if err := writeMeta(dir, meta); err != nil {
		t.Fatal(err)
	}
	return dir
}

func testDriver(t *testing.T) *Driver {
	d, err := New(driver.Env{}, Config{Socket: filepath.Join(t.TempDir(), "none")})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestImportBackupRefusesBackingFile(t *testing.T) {
	dir := backupDirWith(t, "/etc/hostname", &vmMeta{Version: 1, VirtualSize: 1 << 20})
	err := testDriver(t).ImportBackup(context.Background(), &agentv1.DeviceSpec{DeviceId: "d1"}, dir, nil, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "backing file") {
		t.Fatalf("import of a qcow2 with a backing file: %v", err)
	}
}

func TestCaptureRefusesBackingFile(t *testing.T) {
	dir := backupDirWith(t, "/etc/hostname", &vmMeta{Version: 1, VirtualSize: 1 << 20})
	staging := t.TempDir()
	_, err := testDriver(t).CaptureImage(context.Background(), &agentv1.DeviceSpec{DeviceId: "d1"},
		driver.ImageCapture{Staging: staging, Backup: &driver.Backup{ID: "b", Dir: dir}}, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "backing file") {
		t.Fatalf("capture of a qcow2 with a backing file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(staging, "image.qcow2")); err == nil {
		t.Fatal("image was produced")
	}
}

func TestOverlayBackupMustNameItsBase(t *testing.T) {
	// A local overlay backup naming a different file than the recorded base.
	dir := backupDirWith(t, "/etc/hostname", &vmMeta{Version: 1, VirtualSize: 1 << 20, BasePath: "/var/lib/libvirt/images/tb-base.img", BaseFormat: "raw"})
	if err := checkDisk(context.Background(), filepath.Join(dir, backupDisk), &vmMeta{BasePath: "/var/lib/libvirt/images/tb-base.img"}); err == nil {
		t.Fatal("overlay with a foreign backing file accepted")
	}
}

func TestProbeImageRefusesBackingFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "img.qcow2")
	evilQcow2(t, p, "/etc/hostname")
	if _, _, err := probeImage(context.Background(), p); err == nil {
		t.Fatal("base image with backing file accepted")
	}
	d := testDriver(t)
	// ensureBase probes before touching libvirt.
	if _, _, _, err := d.ensureBase(context.Background(), nil, golibvirt.StoragePool{}, &agentv1.ImageSpec{}, p, func(agentv1.DeviceState, string) {}); err == nil {
		t.Fatal("ensureBase accepted it")
	}
	raw := filepath.Join(t.TempDir(), "img.raw")
	os.WriteFile(raw, make([]byte, 8192), 0o600)
	if f, sz, err := probeImage(context.Background(), raw); err != nil || f != "raw" || sz != 8192 {
		t.Fatalf("raw: %s %d %v", f, sz, err)
	}
}

func TestDomainHasExplicitBackingChain(t *testing.T) {
	p := domainParams{Name: "tb-d1", DeviceID: "d1", MemoryMB: 1024, VCPUs: 1, Machine: "q35", CPUMode: "host-passthrough",
		DiskPath: "/pool/d1.qcow2", DiskBus: "virtio", NetModel: "virtio", Video: "virtio", Network: "default", VNCListen: "127.0.0.1"}
	out, err := renderDomain(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "<backingStore/>") || strings.Contains(out, "<backingStore type") {
		t.Errorf("standalone disk must say <backingStore/>:\n%s", out)
	}
	p.BasePath, p.BaseFormat = "/pool/base.img", "qcow2"
	out, _ = renderDomain(p)
	i := strings.Index(out, "<backingStore type='file'>")
	if i < 0 || !strings.Contains(out[i:], "<source file='/pool/base.img'/>") || !strings.Contains(out[i:], "<format type='qcow2'/>") {
		t.Errorf("overlay disk without explicit chain:\n%s", out)
	}
	// The chain ends explicitly.
	if strings.Count(out, "<backingStore/>") != 1 {
		t.Errorf("chain not terminated:\n%s", out)
	}
}
