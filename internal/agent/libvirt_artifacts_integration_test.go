//go:build integration

// Real round trip with the libvirt driver and an in-process fake of the
// dashboard's Artifacts service: a UEFI + Secure Boot + TPM VM (the
// "windows" firmware setup, booting a tiny CirrOS disk) is backed up,
// exported, restored into a NEW device (no template image), its disk,
// UEFI variables and TPM state are compared, it is resized and booted;
// then an image is captured and a third device boots from the artifact.
//
//	go test -c -tags integration -o /tmp/agent.test ./internal/agent
//	sudo TB_IT_DATA_DIR=/var/tmp/tb-it /tmp/agent.test -test.run TestLibvirtArtifacts -test.v -test.timeout 30m
//
// Needs root (libvirt's nvram and swtpm directories), qemu:///system with a
// "default" pool and network, OVMF and swtpm.
package agent

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	golibvirt "github.com/digitalocean/go-libvirt"
	"github.com/digitalocean/go-libvirt/socket/dialers"
	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"google.golang.org/protobuf/proto"

	"github.com/finn-freitag/tb-agent/internal/artifact"
	"github.com/finn-freitag/tb-agent/internal/artifact/artifacttest"
	"github.com/finn-freitag/tb-agent/internal/config"
	"github.com/finn-freitag/tb-agent/internal/driver"
	_ "github.com/finn-freitag/tb-agent/internal/driver/libvirt"
	"github.com/finn-freitag/tb-agent/internal/images"
	"github.com/finn-freitag/tb-agent/internal/licenses"
)

const cirros = "https://download.cirros-cloud.net/0.6.3/cirros-0.6.3-x86_64-disk.img"

func TestLibvirtArtifacts(t *testing.T) {
	dataDir := os.Getenv("TB_IT_DATA_DIR")
	if dataDir == "" {
		t.Skip("TB_IT_DATA_DIR not set")
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	img, err := images.New(dataDir+"/images", log)
	if err != nil {
		t.Fatal(err)
	}
	srv := artifacttest.New()
	cl := artifact.NewClient(srv.Start(t), log)
	img.SetArtifacts(cl)
	lic, _ := licenses.New(map[string]config.LicensePool{}, dataDir)
	drv, err := driver.New("libvirt", driver.Env{NodeName: "it", DataDir: dataDir, Images: img, Licenses: lic, Log: log}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c := drv.Capabilities(context.Background()); !c.Healthy {
		t.Fatalf("driver unhealthy: %s", c.Message)
	}
	m := NewManager(log, map[string]driver.Driver{"libvirt": drv}, lic, newStore(t.TempDir()), NewForwarder("127.0.0.1", nil, log))
	m.artifacts = cl
	m.transferDir = filepath.Join(dataDir, "transfers")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	lv := golibvirt.NewWithDialer(dialers.NewLocal())
	if err := lv.ConnectToURI(golibvirt.QEMUSystem); err != nil {
		t.Fatal(err)
	}
	defer lv.Disconnect()

	src, dst, third := "it-src-"+suffix(), "it-dst-"+suffix(), "it-img-"+suffix()
	t.Cleanup(func() {
		for _, id := range []string{src, dst, third} {
			_ = drv.Destroy(context.Background(), id)
		}
	})
	spec := &agentv1.DeviceSpec{
		DeviceId: src, Hostname: "tb-it-src", Driver: "libvirt", Revision: 1, Power: agentv1.PowerState_POWER_STATE_RUNNING,
		Template: &agentv1.TemplateSpec{Id: "cirros", Family: "windows", GuestProfile: "none", Readiness: "none",
			Params: map[string]string{"secure_boot": "true", "tpm": "true", "disk_bus": "sata", "video": "vga"},
			Image:  &agentv1.ImageSpec{Url: cirros, Format: "qcow2"}},
		Resources: &agentv1.Resources{Vcpus: 1, RamMb: 384, StorageGb: 1},
	}
	m.Apply(spec)
	waitState(t, m, src, 10*time.Minute, func(s *agentv1.DeviceStatus) bool { return s.State == agentv1.DeviceState_DEVICE_STATE_RUNNING })
	time.Sleep(20 * time.Second) // firmware runs, swtpm has written its state

	// Stop + backup + export in one spec (power first: clean backup).
	srv.Allow("a-bk", "up", "up-tok")
	s2 := proto.Clone(spec).(*agentv1.DeviceSpec)
	s2.Revision, s2.Power = 2, agentv1.PowerState_POWER_STATE_STOPPED
	s2.Backups = []*agentv1.BackupSpec{{BackupId: "b1", Export: &agentv1.ArtifactTarget{ArtifactId: "a-bk", UploadToken: "up-tok"}}}
	m.Apply(s2)
	waitState(t, m, src, 10*time.Minute, func(s *agentv1.DeviceStatus) bool {
		return len(s.Backups) == 1 && s.Backups[0].GetExport().GetState() == agentv1.ExportState_EXPORT_STATE_DONE
	})
	a := srv.Get("a-bk")
	t.Logf("exported: %d bytes (content %d), params %v", len(a.Data), a.ContentSize, a.Info.GetParams())
	if a.Info.GetParams()["firmware"] != "uefi-secureboot" || a.Info.GetParams()["tpm"] != "2.0" {
		t.Fatalf("params %v", a.Info.GetParams())
	}

	// Restore into a new device, stopped, with more storage.
	srv.Allow("a-bk", "down", "dl-tok")
	n := proto.Clone(spec).(*agentv1.DeviceSpec)
	n.DeviceId, n.Hostname, n.Revision, n.Power = dst, "tb-it-dst", 1, agentv1.PowerState_POWER_STATE_STOPPED
	n.Resources.StorageGb = 2
	n.Template.Image.Url = "https://invalid.example/never-fetched.img"
	n.Restore = &agentv1.RestoreSpec{Revision: 1, Artifact: &agentv1.ArtifactSource{ArtifactId: "a-bk", DownloadToken: "dl-tok"}}
	m.Apply(n)
	st := waitState(t, m, dst, 10*time.Minute, func(s *agentv1.DeviceStatus) bool {
		return s.RestoreRevision == 1 && s.State == agentv1.DeviceState_DEVICE_STATE_STOPPED
	})
	if st.RestoreError != "" {
		t.Fatalf("restore error: %s", st.RestoreError)
	}
	srcNV, srcTPM, srcDisk := firmwareFiles(t, lv, src)
	dstNV, dstTPM, dstDisk := firmwareFiles(t, lv, dst)
	sameFile(t, "UEFI variables", srcNV, dstNV)
	sameFile(t, "TPM state", srcTPM, dstTPM)
	if out, err := exec.Command("qemu-img", "compare", srcDisk, dstDisk).CombinedOutput(); err != nil && !strings.Contains(string(out), "size mismatch") {
		t.Fatalf("disks differ: %v %s", err, out)
	} else {
		t.Logf("qemu-img compare: %s", strings.TrimSpace(string(out)))
	}
	if g := st.GetAppliedResources().GetStorageGb(); g != 2 {
		t.Fatalf("restored disk not grown to 2 GB: %v", st.GetAppliedResources())
	}

	// Resize while stopped, then boot the restored device.
	n2 := proto.Clone(n).(*agentv1.DeviceSpec)
	n2.Revision, n2.Resources.RamMb, n2.Resources.Vcpus, n2.Resources.StorageGb = 2, 512, 2, 3
	m.Apply(n2)
	waitState(t, m, dst, 2*time.Minute, func(s *agentv1.DeviceStatus) bool {
		r := s.GetAppliedResources()
		return r.GetRamMb() == 512 && r.GetVcpus() == 2 && r.GetStorageGb() == 3 && !s.ResourcesPending
	})
	n3 := proto.Clone(n2).(*agentv1.DeviceSpec)
	n3.Revision, n3.Power = 3, agentv1.PowerState_POWER_STATE_RUNNING
	m.Apply(n3)
	waitState(t, m, dst, 5*time.Minute, func(s *agentv1.DeviceStatus) bool { return s.State == agentv1.DeviceState_DEVICE_STATE_RUNNING })
	time.Sleep(10 * time.Second)
	if st := statusOf(m, dst); st.State != agentv1.DeviceState_DEVICE_STATE_RUNNING {
		t.Fatalf("restored device did not keep running: %v", st)
	}
	// Live disk grow while running.
	n4 := proto.Clone(n3).(*agentv1.DeviceSpec)
	n4.Revision, n4.Resources.StorageGb = 4, 4
	m.Apply(n4)
	waitState(t, m, dst, 2*time.Minute, func(s *agentv1.DeviceStatus) bool { return s.GetAppliedResources().GetStorageGb() == 4 })
	t.Log("restored device boots; resized offline and live")

	// Image capture from the stopped source, then a device booting it.
	srv.Allow("a-img", "up", "cap")
	s3 := proto.Clone(s2).(*agentv1.DeviceSpec)
	s3.Revision = 3
	s3.ImageCaptures = []*agentv1.ImageCaptureSpec{{CaptureId: "c1", Generalize: true, Target: &agentv1.ArtifactTarget{ArtifactId: "a-img", UploadToken: "cap"}}}
	m.Apply(s3)
	st = waitState(t, m, src, 10*time.Minute, func(s *agentv1.DeviceStatus) bool {
		return len(s.ImageCaptures) == 1 && s.ImageCaptures[0].State == agentv1.CaptureState_CAPTURE_STATE_READY
	})
	t.Logf("captured: %v", st.ImageCaptures[0])
	srv.Allow("a-img", "down", "img-tok")
	ld := proto.Clone(spec).(*agentv1.DeviceSpec)
	ld.DeviceId, ld.Hostname = third, "tb-it-img"
	ld.Template.Family, ld.Template.Params = "linux", nil
	ld.Template.Image = &agentv1.ImageSpec{Url: "artifact:a-img", Format: "qcow2", Sha256: srv.Get("a-img").SHA256, DownloadToken: "img-tok"}
	m.Apply(ld)
	waitState(t, m, third, 10*time.Minute, func(s *agentv1.DeviceStatus) bool { return s.State == agentv1.DeviceState_DEVICE_STATE_RUNNING })
	t.Log("device booted from the captured image artifact")

	for _, id := range []string{src, dst, third} {
		m.Delete(id)
	}
	for _, id := range []string{src, dst, third} {
		waitGone(t, m, id, 3*time.Minute)
		assertNothingLeft(t, id)
	}
	_ = os.RemoveAll(img.ArtifactCachePath("a-img"))
	if entries, _ := os.ReadDir(m.transferDir); len(entries) != 0 {
		t.Fatalf("transfer leftovers: %v", entries)
	}
}

func suffix() string { return strings.ReplaceAll(time.Now().Format("150405.000"), ".", "") }

func statusOf(m *Manager, id string) *agentv1.DeviceStatus {
	for _, s := range m.Statuses() {
		if s.DeviceId == id {
			return s
		}
	}
	return nil
}

// firmwareFiles returns the NVRAM file, TPM state file and disk of a domain.
func firmwareFiles(t *testing.T, lv *golibvirt.Libvirt, id string) (nvram, tpm, disk string) {
	dom, err := lv.DomainLookupByName(driver.DomainName(id))
	if err != nil {
		t.Fatal(err)
	}
	x, err := lv.DomainGetXMLDesc(dom, golibvirt.DomainXMLInactive)
	if err != nil {
		t.Fatal(err)
	}
	cut := func(s, a, b string) string {
		_, rest, _ := strings.Cut(s, a)
		v, _, _ := strings.Cut(rest, b)
		return v
	}
	nvram = cut(cut(x, "<nvram", "</nvram>"), ">", "<")
	if nvram == "" {
		nvram = cut(cut(x, "<nvram", "</nvram>"), ">", "")
	}
	uuid := cut(x, "<uuid>", "</uuid>")
	tpm = filepath.Join("/var/lib/libvirt/swtpm", uuid, "tpm2", "tpm2-00.permall")
	disk = cut(cut(x, "device='disk'", "</disk>"), "<source file='", "'")
	return nvram, tpm, disk
}

func sameFile(t *testing.T, what, a, b string) {
	t.Helper()
	x, err := os.ReadFile(a)
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	y, err := os.ReadFile(b)
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if !bytes.Equal(x, y) || len(x) == 0 {
		t.Fatalf("%s differs (%s vs %s)", what, a, b)
	}
	t.Logf("%s identical (%d bytes)", what, len(x))
}

var _ = io.Discard
