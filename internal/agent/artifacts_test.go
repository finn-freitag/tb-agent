package agent

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"google.golang.org/protobuf/proto"

	"github.com/finn-freitag/tb-agent/internal/artifact"
	"github.com/finn-freitag/tb-agent/internal/artifact/artifacttest"
	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/hostinfo"
)

// artFake is a driver with artifact backups, image capture and resize.
type artFake struct {
	mu       sync.Mutex
	devs     map[string]*artDev
	fromTpl  int // devices created from the template image
	imported int // devices created from artifacts
}

type artDev struct {
	state agentv1.DeviceState
	disk  string
	res   *agentv1.Resources
}

func newArtFake() *artFake { return &artFake{devs: map[string]*artDev{}} }

func (f *artFake) Name() string { return "artfake" }
func (f *artFake) Capabilities(context.Context) *agentv1.DriverCapabilities {
	return &agentv1.DriverCapabilities{Name: "artfake", Healthy: true}
}
func (f *artFake) Ensure(_ context.Context, s *agentv1.DeviceSpec, r driver.Reporter) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.devs[s.DeviceId]
	if !ok {
		f.fromTpl++
		d = &artDev{disk: "template", res: proto.Clone(s.GetResources()).(*agentv1.Resources)}
		f.devs[s.DeviceId] = d
	}
	d.state = agentv1.DeviceState_DEVICE_STATE_RUNNING
	if s.Power == agentv1.PowerState_POWER_STATE_STOPPED {
		d.state = agentv1.DeviceState_DEVICE_STATE_STOPPED
	}
	return nil
}
func (f *artFake) Destroy(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.devs, id)
	return nil
}
func (f *artFake) List(context.Context) ([]*agentv1.DeviceStatus, error) { return nil, nil }
func (f *artFake) Status(_ context.Context, id string) (*agentv1.DeviceStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.devs[id]
	if !ok {
		return &agentv1.DeviceStatus{DeviceId: id, State: agentv1.DeviceState_DEVICE_STATE_DESTROYED}, nil
	}
	return &agentv1.DeviceStatus{DeviceId: id, State: d.state}, nil
}
func (f *artFake) disk(id string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if d := f.devs[id]; d != nil {
		return d.disk
	}
	return ""
}
func (f *artFake) setDisk(id, v string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.devs[id].disk = v
}

func (f *artFake) BackupsSupported() bool { return true }
func (f *artFake) CreateBackup(_ context.Context, s *agentv1.DeviceSpec, b driver.Backup, _ func(string)) (int64, error) {
	return 0, os.WriteFile(filepath.Join(b.Dir, "disk"), []byte(f.disk(s.DeviceId)), 0o600)
}
func (f *artFake) RestoreBackup(context.Context, *agentv1.DeviceSpec, driver.Backup, func(string)) error { return nil }
func (f *artFake) DeleteBackup(context.Context, string, driver.Backup) error                         { return nil }
func (f *artFake) BackupArtifactsSupported() bool                                                     { return true }
func (f *artFake) ArtifactBackend(*agentv1.DeviceSpec) string                                         { return "" }
func (f *artFake) ExportBackup(_ context.Context, _ *agentv1.DeviceSpec, b driver.Backup, _ string, _ func(string)) (*driver.BackupExport, error) {
	return &driver.BackupExport{Dir: b.Dir, MinStorageGB: 10, Params: map[string]string{"firmware": "uefi"}}, nil
}
func (f *artFake) ImportBackup(_ context.Context, s *agentv1.DeviceSpec, dir string, info *agentv1.ArtifactInfo, _ func(string)) error {
	data, err := os.ReadFile(filepath.Join(dir, "disk"))
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.devs[s.DeviceId]
	if !ok {
		f.imported++
		d = &artDev{res: proto.Clone(s.GetResources()).(*agentv1.Resources)}
		f.devs[s.DeviceId] = d
	}
	d.disk, d.state = string(data), agentv1.DeviceState_DEVICE_STATE_STOPPED
	return nil
}
func (f *artFake) ImageCaptureSupported() bool { return true }
func (f *artFake) CaptureImage(_ context.Context, s *agentv1.DeviceSpec, c driver.ImageCapture, _ func(string)) (*driver.CapturedImage, error) {
	p := filepath.Join(c.Staging, "image.qcow2")
	if err := os.WriteFile(p, []byte("QFI\xfb"+f.disk(s.DeviceId)), 0o600); err != nil {
		return nil, err
	}
	return &driver.CapturedImage{Path: p, Format: "qcow2", MinStorageGB: 10, Generalized: c.Generalize, Notes: "generalized"}, nil
}
func (f *artFake) ResizeCapabilities() *agentv1.ResizeCapabilities {
	return &agentv1.ResizeCapabilities{CpuRam: true, Disk: true, DiskLive: true}
}
func (f *artFake) AppliedResources(_ context.Context, id string) (*agentv1.Resources, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if d := f.devs[id]; d != nil {
		return proto.Clone(d.res).(*agentv1.Resources), nil
	}
	return nil, nil
}
func (f *artFake) Resize(_ context.Context, s *agentv1.DeviceSpec, req driver.ResizeRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := f.devs[s.DeviceId]
	if req.CPURAM {
		d.res.Vcpus, d.res.RamMb, d.res.CpuCapPercent = s.GetResources().GetVcpus(), s.GetResources().GetRamMb(), s.GetResources().GetCpuCapPercent()
	}
	if req.Disk {
		d.res.StorageGb = s.GetResources().GetStorageGb()
	}
	return nil
}

type nopLicenses struct{}

func (nopLicenses) Resolve(string, *agentv1.LicenseSpec) (string, error) { return "", nil }
func (nopLicenses) Release(string)                                     {}

func waitStatus(t *testing.T, m *Manager, id string, what string, ok func(*agentv1.DeviceStatus) bool) *agentv1.DeviceStatus {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var last *agentv1.DeviceStatus
	for time.Now().Before(deadline) {
		for _, s := range m.Statuses() {
			if s.DeviceId == id {
				last = s
				if ok(s) {
					return s
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s; last status %v", what, last)
	return nil
}

func TestArtifactsExportRestoreCaptureResize(t *testing.T) {
	artifact.Reserve = 0
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := artifacttest.New()
	cl := artifact.NewClient(srv.Start(t), log)
	cl.MinBackoff, cl.MaxBackoff = time.Millisecond, 10*time.Millisecond
	drv := newArtFake()
	dir := t.TempDir()
	m := NewManager(log, map[string]driver.Driver{"artfake": drv}, nopLicenses{}, newStore(dir), NewForwarder("127.0.0.1", nil, log))
	m.artifacts = cl
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	running := func(s *agentv1.DeviceStatus) bool { return s.State == agentv1.DeviceState_DEVICE_STATE_RUNNING }

	spec := &agentv1.DeviceSpec{DeviceId: "d1", Driver: "artfake", Revision: 1, Power: agentv1.PowerState_POWER_STATE_RUNNING,
		Template:  &agentv1.TemplateSpec{Id: "debian", Family: "linux", Readiness: "none"},
		Resources: &agentv1.Resources{Vcpus: 1, RamMb: 512, StorageGb: 10}, PasswordRevision: 3}
	m.Apply(spec)
	waitStatus(t, m, "d1", "running", running)
	drv.setDisk("d1", "v1")

	// Backup with export; the first token is rejected: on hold.
	s2 := proto.Clone(spec).(*agentv1.DeviceSpec)
	s2.Revision = 2
	s2.Backups = []*agentv1.BackupSpec{{BackupId: "b1", Export: &agentv1.ArtifactTarget{ArtifactId: "a1", UploadToken: "old"}}}
	m.Apply(s2)
	st := waitStatus(t, m, "d1", "token rejected", func(s *agentv1.DeviceStatus) bool {
		return slices.Contains(s.TokenRejectedArtifacts, "a1") && len(s.Backups) == 1 && s.Backups[0].GetExport().GetState() == agentv1.ExportState_EXPORT_STATE_PENDING
	})
	if st.Backups[0].State != agentv1.BackupState_BACKUP_STATE_READY {
		t.Fatalf("backup %v", st.Backups[0])
	}
	srv.Allow("a1", "up", "fresh")
	s3 := proto.Clone(s2).(*agentv1.DeviceSpec)
	s3.Revision = 3
	s3.Backups[0].Export.UploadToken = "fresh"
	m.Apply(s3)
	st = waitStatus(t, m, "d1", "export done", func(s *agentv1.DeviceStatus) bool {
		return len(s.Backups) == 1 && s.Backups[0].GetExport().GetState() == agentv1.ExportState_EXPORT_STATE_DONE
	})
	if len(st.TokenRejectedArtifacts) != 0 {
		t.Fatalf("still rejected: %v", st.TokenRejectedArtifacts)
	}
	a := srv.Get("a1")
	if a == nil || a.Info.GetKind() != agentv1.ArtifactKind_ARTIFACT_KIND_BACKUP || a.Info.GetMinStorageGb() != 10 ||
		a.Info.GetArch() != hostinfo.Arch() || a.Info.GetSourceDeviceId() != "d1" || a.Info.GetPasswordRevision() != 3 ||
		a.Info.GetParams()["firmware"] != "uefi" || st.Backups[0].Export.Sha256 != a.SHA256 {
		t.Fatalf("artifact %+v", a)
	}

	// Restore into a new device: created from the artifact, not the template.
	srv.Allow("a1", "down", "dl")
	tplBefore := drv.fromTpl
	n := &agentv1.DeviceSpec{DeviceId: "d2", Driver: "artfake", Revision: 1, Power: agentv1.PowerState_POWER_STATE_RUNNING,
		Template:  &agentv1.TemplateSpec{Id: "debian", Family: "linux", Readiness: "none"},
		Resources: &agentv1.Resources{Vcpus: 2, RamMb: 1024, StorageGb: 20}, PasswordRevision: 5,
		Restore: &agentv1.RestoreSpec{Revision: 1, Artifact: &agentv1.ArtifactSource{ArtifactId: "a1", DownloadToken: "dl"}}}
	m.Apply(n)
	st = waitStatus(t, m, "d2", "restored", func(s *agentv1.DeviceStatus) bool { return s.RestoreRevision == 1 && running(s) })
	if st.RestoreError != "" || drv.disk("d2") != "v1" || drv.fromTpl != tplBefore || drv.imported != 1 {
		t.Fatalf("restore: %v disk=%q tpl=%d imported=%d", st, drv.disk("d2"), drv.fromTpl, drv.imported)
	}
	// Another device id: the restored password counts as revision 0.
	m.mu.Lock()
	pw := m.devices["d2"].pwRev
	m.mu.Unlock()
	if pw != 0 {
		t.Fatalf("password revision %d, want 0", pw)
	}

	// Incompatible: storage below min_storage_gb. FAILED, nothing created.
	bad := proto.Clone(n).(*agentv1.DeviceSpec)
	bad.DeviceId, bad.Resources.StorageGb = "d3", 5
	m.Apply(bad)
	st = waitStatus(t, m, "d3", "restore error", func(s *agentv1.DeviceStatus) bool { return s.RestoreRevision == 1 })
	if st.State != agentv1.DeviceState_DEVICE_STATE_FAILED || st.RestoreError == "" || drv.fromTpl != tplBefore {
		t.Fatalf("incompatible restore: %v tpl=%d", st, drv.fromTpl)
	}
	time.Sleep(200 * time.Millisecond)
	if drv.fromTpl != tplBefore || drv.disk("d3") != "" {
		t.Fatal("fell back to a template install")
	}

	// Existing device restore from the artifact.
	drv.setDisk("d1", "v2")
	s4 := proto.Clone(s3).(*agentv1.DeviceSpec)
	s4.Revision = 4
	s4.Restore = &agentv1.RestoreSpec{Revision: 7, Artifact: &agentv1.ArtifactSource{ArtifactId: "a1", DownloadToken: "dl"}}
	m.Apply(s4)
	waitStatus(t, m, "d1", "restored", func(s *agentv1.DeviceStatus) bool { return s.RestoreRevision == 7 && running(s) })
	if drv.disk("d1") != "v1" {
		t.Fatalf("disk %q", drv.disk("d1"))
	}

	// Image capture.
	srv.Allow("img1", "up", "cap")
	s5 := proto.Clone(s4).(*agentv1.DeviceSpec)
	s5.Revision = 5
	s5.ImageCaptures = []*agentv1.ImageCaptureSpec{{CaptureId: "c1", Generalize: true, Target: &agentv1.ArtifactTarget{ArtifactId: "img1", UploadToken: "cap"}}}
	m.Apply(s5)
	st = waitStatus(t, m, "d1", "capture ready", func(s *agentv1.DeviceStatus) bool {
		return len(s.ImageCaptures) == 1 && s.ImageCaptures[0].State == agentv1.CaptureState_CAPTURE_STATE_READY
	})
	img := srv.Get("img1")
	if img == nil || img.Info.GetKind() != agentv1.ArtifactKind_ARTIFACT_KIND_IMAGE || !img.Info.GetGeneralized() || img.Info.GetFormat() != "qcow2" ||
		st.ImageCaptures[0].Sha256 != img.SHA256 || st.ImageCaptures[0].Format != "qcow2" {
		t.Fatalf("image %+v status %v", img, st.ImageCaptures[0])
	}

	// Resize: RAM can't change live -> pending; disk grows live.
	s6 := proto.Clone(s5).(*agentv1.DeviceSpec)
	s6.Revision, s6.ImageCaptures = 6, nil
	s6.Resources.RamMb, s6.Resources.StorageGb = 2048, 30
	m.Apply(s6)
	st = waitStatus(t, m, "d1", "resize pending", func(s *agentv1.DeviceStatus) bool {
		return s.ResourcesPending && s.GetAppliedResources().GetStorageGb() == 30
	})
	if st.GetAppliedResources().GetRamMb() != 512 {
		t.Fatalf("applied %v", st.AppliedResources)
	}
	s7 := proto.Clone(s6).(*agentv1.DeviceSpec)
	s7.Revision, s7.Power = 7, agentv1.PowerState_POWER_STATE_STOPPED
	m.Apply(s7)
	waitStatus(t, m, "d1", "resized when stopped", func(s *agentv1.DeviceStatus) bool {
		return !s.ResourcesPending && s.GetAppliedResources().GetRamMb() == 2048 && s.State == agentv1.DeviceState_DEVICE_STATE_STOPPED
	})
	s8 := proto.Clone(s7).(*agentv1.DeviceSpec)
	s8.Revision, s8.Resources.StorageGb = 8, 5
	m.Apply(s8)
	waitStatus(t, m, "d1", "shrink refused", func(s *agentv1.DeviceStatus) bool { return s.ResizeError == "storage cannot shrink below 30 GB" })
}
