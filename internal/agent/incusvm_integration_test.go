//go:build integration

// Real test of the incus-vm driver against a local Incus daemon (run as a
// user that may use its socket):
//
//	TB_IT_DATA_DIR=/some/dir go test -tags integration -run TestIncusVM -v -timeout 40m ./internal/agent
//
// TB_IT_INCUS_IMAGE selects the image: "incus:images:debian/13/cloud"
// (default) or the https URL of a plain cloud image (imported into Incus).
// It boots a VM, checks logins, writes a marker, takes a backup, exports it,
// restores it into a second device, captures an image, and removes everything.
// Only one VM runs at a time.
package agent

import (
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/driver/lxc"
	"github.com/finn-freitag/tb-agent/internal/images"
)

func TestIncusVM(t *testing.T) {
	dataDir := os.Getenv("TB_IT_DATA_DIR")
	if dataDir == "" {
		t.Skip("TB_IT_DATA_DIR not set")
	}
	url := os.Getenv("TB_IT_INCUS_IMAGE")
	if url == "" {
		url = "incus:images:debian/13/cloud"
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	img, err := images.New(dataDir+"/images", log)
	if err != nil {
		t.Fatal(err)
	}
	drvDir := filepath.Join(dataDir, "incus-vm")
	d := lxc.NewVM(driver.Env{NodeName: "it", DataDir: drvDir, Images: img, Log: log}, lxc.Config{})
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Minute)
	defer cancel()
	if c := d.Capabilities(ctx); !c.Healthy {
		t.Fatal(c.Message)
	}

	mk := func(id string, power agentv1.PowerState) *agentv1.DeviceSpec {
		return &agentv1.DeviceSpec{
			DeviceId: id, Hostname: "tb-it-" + id, Driver: "incus-vm", Revision: 1, Power: power,
			Template: &agentv1.TemplateSpec{Id: "debian-13-incus-vm", Family: "linux", GuestProfile: "cloud-init", Readiness: "ssh", DefaultUser: "tossbox",
				Image: &agentv1.ImageSpec{Url: url}},
			Resources:         &agentv1.Resources{Vcpus: 1, RamMb: 1024, StorageGb: 5},
			Services:          []*agentv1.ServiceSpec{{Name: "ssh", InternalPort: 22, PublicPort: 40000, Username: "tossbox", Password: "it-password-0123456789"}},
			SshAuthorizedKeys: nil,
		}
	}
	report := func(s agentv1.DeviceState, m string) { t.Logf("%v: %s", s, m) }
	a, b := "it-vm-a", "it-vm-b"
	t.Cleanup(func() {
		_ = d.Destroy(context.Background(), a)
		_ = d.Destroy(context.Background(), b)
	})

	// ssh waits until the guest answers with the password.
	run := func(id, cmd string) string {
		t.Helper()
		var out string
		var err error
		deadline := time.Now().Add(12 * time.Minute)
		for time.Now().Before(deadline) {
			var st *agentv1.DeviceStatus
			if st, err = d.Status(ctx, id); err == nil && st.InternalIp != "" {
				out, err = sshRun(net.JoinHostPort(st.InternalIp, "22"), "tossbox", "it-password-0123456789", cmd)
				if err == nil {
					return out
				}
			}
			time.Sleep(10 * time.Second)
		}
		t.Fatalf("ssh %s: %v (%q)", id, err, out)
		return ""
	}

	specA := mk(a, agentv1.PowerState_POWER_STATE_RUNNING)
	start := time.Now()
	if err := d.Ensure(ctx, specA, report); err != nil {
		t.Fatal(err)
	}
	out := run(a, "hostname; sudo -n true && echo priv-ok; echo marker-"+a+" > /home/tossbox/marker; sync; systemd-detect-virt")
	t.Logf("device a ready after %s: %q", time.Since(start).Round(time.Second), out)
	for _, want := range []string{"tb-it-" + a, "priv-ok", "kvm"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q: %q", want, out)
		}
	}

	// Backup, artifact export.
	bk := driver.Backup{ID: "bk1"}
	if _, err := d.CreateBackup(ctx, specA, bk, func(m string) { t.Log(m) }); err != nil {
		t.Fatal(err)
	}
	staging := tempIn(t, dataDir)
	exp, err := d.ExportBackup(ctx, specA, bk, staging, func(m string) { t.Log(m) })
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(exp.Dir, "instance.tar")); err != nil || fi.Size() < 1<<20 {
		t.Fatalf("export: %v %v", fi, err)
	}
	t.Logf("exported: %+v", exp)

	// Image capture (of the backup, device keeps running).
	capDir := tempIn(t, dataDir)
	ci, err := d.CaptureImage(ctx, specA, driver.ImageCapture{ID: "cap1", Backup: &bk, Staging: capDir}, func(m string) { t.Log(m) })
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	t.Logf("captured image: %+v", ci)

	// Stop A (only one VM at a time), restore the artifact into a new device B.
	specA.Power = agentv1.PowerState_POWER_STATE_STOPPED
	if err := d.Ensure(ctx, specA, report); err != nil {
		t.Fatal(err)
	}
	specB := mk(b, agentv1.PowerState_POWER_STATE_STOPPED)
	if err := d.ImportBackup(ctx, specB, exp.Dir, &agentv1.ArtifactInfo{Backend: d.ArtifactBackend(specB)}, func(m string) { t.Log(m) }); err != nil {
		t.Fatalf("import: %v", err)
	}
	specB.Power = agentv1.PowerState_POWER_STATE_RUNNING
	if err := d.Ensure(ctx, specB, report); err != nil {
		t.Fatal(err)
	}
	out = run(b, "cat /home/tossbox/marker")
	if !strings.Contains(out, "marker-"+a) {
		t.Fatalf("restored device lacks the marker: %q", out)
	}
	t.Log("artifact restore ok")

	// Resize (stopped): the driver reports what the instance has.
	specB.Power = agentv1.PowerState_POWER_STATE_STOPPED
	if err := d.Ensure(ctx, specB, report); err != nil {
		t.Fatal(err)
	}
	specB.Resources = &agentv1.Resources{Vcpus: 2, RamMb: 1536, StorageGb: 7}
	if err := d.Resize(ctx, specB, driver.ResizeRequest{CPURAM: true, Disk: true}); err != nil {
		t.Fatal(err)
	}
	if ap, err := d.AppliedResources(ctx, b); err != nil || ap.Vcpus != 2 || ap.RamMb != 1536 || ap.StorageGb != 7 {
		t.Fatalf("applied %v %v", ap, err)
	}

	for _, id := range []string{a, b} {
		if err := d.Destroy(ctx, id); err != nil {
			t.Fatal(err)
		}
		if st, _ := d.Status(ctx, id); st.State != agentv1.DeviceState_DEVICE_STATE_DESTROYED {
			t.Fatalf("%s not destroyed: %v", id, st.State)
		}
	}
	if m, _ := filepath.Glob(filepath.Join(drvDir, "*.iso")); len(m) > 0 {
		t.Fatalf("seed ISOs left: %v", m)
	}
}

// tempIn is t.TempDir below dir (the system temp dir is a small tmpfs).
func tempIn(t *testing.T, dir string) string {
	t.Helper()
	p, err := os.MkdirTemp(dir, "staging-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(p) })
	return p
}

// TestIncusVMOffline: an Incus image VM with the offline policy provisions
// online, then moves to the offline bridge (no internet, SSH still works).
func TestIncusVMOffline(t *testing.T) {
	dataDir := os.Getenv("TB_IT_DATA_DIR")
	if dataDir == "" {
		t.Skip("TB_IT_DATA_DIR not set")
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	img, _ := images.New(dataDir+"/images", log)
	d := lxc.NewVM(driver.Env{NodeName: "it", DataDir: filepath.Join(dataDir, "incus-vm"), Images: img, Log: log}, lxc.Config{})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	id := "it-vm-off"
	if os.Getenv("TB_IT_KEEP") == "" {
		t.Cleanup(func() { _ = d.Destroy(context.Background(), id) })
	}
	spec := &agentv1.DeviceSpec{
		DeviceId: id, Hostname: "tb-it-off", Driver: "incus-vm", Revision: 1, Power: agentv1.PowerState_POWER_STATE_RUNNING,
		NetworkPolicy: "offline",
		Template: &agentv1.TemplateSpec{Id: "debian-13", Family: "linux", GuestProfile: "cloud-init", Readiness: "ssh", DefaultUser: "tossbox",
			Image: &agentv1.ImageSpec{Url: "incus:images:debian/13/cloud"}},
		Resources: &agentv1.Resources{Vcpus: 1, RamMb: 1024, StorageGb: 5},
		Services:  []*agentv1.ServiceSpec{{Name: "ssh", InternalPort: 22, PublicPort: 40000, Username: "tossbox", Password: "it-password-0123456789"}},
	}
	if err := d.Ensure(ctx, spec, func(s agentv1.DeviceState, m string) { t.Logf("%v: %s", s, m) }); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Minute)
	for {
		st, err := d.Status(ctx, id)
		if err == nil && st.InternalIp != "" {
			if out, err := sshRun(net.JoinHostPort(st.InternalIp, "22"), "tossbox", "it-password-0123456789",
				"hostname; (timeout 5 getent hosts deb.debian.org || echo no-dns); (timeout 5 bash -c 'echo > /dev/tcp/1.1.1.1/53' && echo reachable || echo unreachable)"); err == nil {
				t.Logf("offline device: %q", out)
				if !strings.Contains(out, "unreachable") { // (a host resolver listening on the bridge may still answer DNS)
					t.Fatalf("device still has internet: %q", out)
				}
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no ssh: %v", err)
		}
		time.Sleep(10 * time.Second)
	}
}
