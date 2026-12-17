package hyperv

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

func TestBackupRestoreExportImport(t *testing.T) {
	h := setup(t, qcowImage(t, ""), nil)
	ctx := context.Background()
	spec := linuxSpec("bk")
	if err := h.d.Ensure(ctx, spec, nop); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	b := driver.Backup{ID: "b1", Dir: dir}
	n, err := h.d.CreateBackup(ctx, spec, b, func(string) {})
	if err != nil || n != 0 {
		t.Fatalf("backup: %d %v", n, err)
	}
	var a map[string]any
	h.ps.named("backup")[0].decode(t, &a)
	if a["name"] != "tb-bk" || a["dest"] != filepath.Join(dir, "disk.vhdx") {
		t.Errorf("backup args: %v", a)
	}
	if _, err := os.Stat(filepath.Join(dir, "disk.vhdx")); err != nil {
		t.Fatal(err)
	}
	// Export: the backup is self-contained.
	exp, err := h.d.ExportBackup(ctx, spec, b, t.TempDir(), func(string) {})
	if err != nil || exp.Dir != dir || exp.MinStorageGB != 20 || exp.Params["generation"] != "2" || exp.Params["secure_boot"] != templateLinux {
		t.Fatalf("export: %+v %v", exp, err)
	}
	// Restore replaces the disk of the existing VM.
	spec.Resources.StorageGb = 40
	if err := h.d.RestoreBackup(ctx, spec, b, func(string) {}); err != nil {
		t.Fatal(err)
	}
	var r struct {
		Name, Src, Disk string
		SizeBytes       int64
	}
	h.ps.named("restore")[0].decode(t, &r)
	if r.Name != "tb-bk" || r.Src != filepath.Join(dir, "disk.vhdx") || r.Disk != h.d.diskPath("bk") || r.SizeBytes != 40<<30 {
		t.Errorf("restore args: %+v", r)
	}
	// Import into a device that doesn't exist: no image fetch, no seed, stays off.
	nspec := linuxSpec("moved")
	nspec.Resources.StorageGb = 30
	nspec.NetworkPolicy = "offline"
	qemuBefore := len(h.qemuArgs)
	if err := h.d.ImportBackup(ctx, nspec, dir, &agentv1.ArtifactInfo{}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	var c createArgs
	cr := h.ps.named("create")
	cr[len(cr)-1].decode(t, &c)
	if c.ImportFrom != filepath.Join(dir, "disk.vhdx") || c.Parent != "" || c.ISO != "" || c.SizeBytes != 30<<30 || c.Name != "tb-moved" {
		t.Errorf("import create args: %+v", c)
	}
	if len(h.qemuArgs) != qemuBefore {
		t.Error("import converted an image")
	}
	vm := h.ps.vms["tb-moved"]
	if m, _ := parseNotes(vm.Notes); !m.Ready || vm.State != "Off" {
		t.Errorf("imported VM: %+v", vm)
	}
	// Import into an existing device restores it.
	if err := h.d.ImportBackup(ctx, spec, dir, &agentv1.ArtifactInfo{}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if len(h.ps.named("restore")) != 2 {
		t.Error("existing device not restored")
	}
	// Broken artifacts are rejected.
	if err := h.d.ImportBackup(ctx, linuxSpec("x1"), t.TempDir(), &agentv1.ArtifactInfo{}, func(string) {}); err == nil {
		t.Error("artifact without metadata accepted")
	}
	// Failed imports leave nothing behind.
	h.ps.fail["acl"] = os.ErrInvalid
	if err := h.d.ImportBackup(ctx, linuxSpec("x2"), dir, &agentv1.ArtifactInfo{}, func(string) {}); err == nil || h.ps.vms["tb-x2"] != nil {
		t.Errorf("failed import: %v", err)
	}
}

func TestImageCapture(t *testing.T) {
	h := setup(t, qcowImage(t, ""), nil)
	ctx := context.Background()
	spec := windowsSpec("cap")
	spec.Template.Image.Url = "local:x.qcow2"
	if err := h.d.Ensure(ctx, spec, nop); err != nil {
		t.Fatal(err)
	}
	staging := t.TempDir()
	img, err := h.d.CaptureImage(ctx, spec, driver.ImageCapture{ID: "i1", Generalize: true, Staging: staging}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	if img.Format != "vhdx" || img.Path != filepath.Join(staging, "image.vhdx") || img.MinStorageGB != 20 || img.Generalized {
		t.Errorf("image: %+v", img)
	}
	if !strings.Contains(img.Notes, "sysprep") || img.Params["tpm"] != "2.0" || img.Params["secure_boot"] != templateWindows {
		t.Errorf("notes/params: %+v", img)
	}
	// From a backup: copied, not re-read from the VM.
	dir := t.TempDir()
	if _, err := h.d.CreateBackup(ctx, spec, driver.Backup{ID: "b", Dir: dir}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	st2 := t.TempDir()
	if _, err := h.d.CaptureImage(ctx, spec, driver.ImageCapture{ID: "i2", Backup: &driver.Backup{ID: "b", Dir: dir}, Staging: st2}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if len(h.ps.named("copy")) != 1 || len(h.ps.named("backup")) != 2 {
		t.Errorf("calls: copy=%d backup=%d", len(h.ps.named("copy")), len(h.ps.named("backup")))
	}
}

func TestResize(t *testing.T) {
	h := setup(t, qcowImage(t, ""), nil)
	ctx := context.Background()
	spec := linuxSpec("rs")
	spec.Power = agentv1.PowerState_POWER_STATE_STOPPED
	if err := h.d.Ensure(ctx, spec, nop); err != nil {
		t.Fatal(err)
	}
	cur, err := h.d.AppliedResources(ctx, "rs")
	if err != nil || cur.Vcpus != 2 || cur.RamMb != 2048 || cur.StorageGb != 20 || cur.CpuCapPercent != 50 {
		t.Fatalf("applied: %+v %v", cur, err)
	}
	spec.Resources = &agentv1.Resources{Vcpus: 4, RamMb: 4096, StorageGb: 50, CpuCapPercent: 25}
	if err := h.d.Resize(ctx, spec, driver.ResizeRequest{CPURAM: true, Disk: true}); err != nil {
		t.Fatal(err)
	}
	cur, _ = h.d.AppliedResources(ctx, "rs")
	if cur.Vcpus != 4 || cur.RamMb != 4096 || cur.StorageGb != 50 || cur.CpuCapPercent != 25 {
		t.Errorf("after resize: %+v", cur)
	}
	var a map[string]any
	rc := h.ps.named("resize")
	rc[0].decode(t, &a)
	if a["capMax"] != float64(50) { // 25% of 8 cores on 4 vCPUs
		t.Errorf("capMax: %v", a["capMax"])
	}
	// Live CPU/RAM is refused, live disk growth is fine.
	if err := h.d.Resize(ctx, spec, driver.ResizeRequest{CPURAM: true, Live: true}); err == nil {
		t.Error("live CPU/RAM resize accepted")
	}
	if err := h.d.Resize(ctx, spec, driver.ResizeRequest{Disk: true, Live: true}); err != nil {
		t.Error(err)
	}
	if r, err := h.d.AppliedResources(ctx, "nobody"); r != nil || err != nil {
		t.Errorf("missing device: %v %v", r, err)
	}
	if err := h.d.Resize(ctx, spec, driver.ResizeRequest{Disk: true}); err != nil {
		t.Error(err)
	}
	spec.DeviceId = "nobody"
	if err := h.d.Resize(ctx, spec, driver.ResizeRequest{Disk: true}); err == nil {
		t.Error("resize of a missing device accepted")
	}
}
