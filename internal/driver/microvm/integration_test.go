//go:build linux && integration

// Real end-to-end test of the microvm driver (needs root, KVM, the VMM
// binaries, nft, ip, qemu-img and mke2fs). It boots one small VM at a time.
//
//	go test -c -tags integration -o /tmp/microvm.test ./internal/driver/microvm
//	sudo TB_IT_DATA_DIR=/tmp/tbit TB_IT_BACKEND=firecracker TB_IT_DL=/tmp/mvmwork/dl /tmp/microvm.test -test.v -test.run TestMicroVM -test.timeout 30m
//
// TB_IT_DL holds the Debian cloud image (debian-13-genericcloud-amd64.qcow2),
// the kernel (vmlinux-6.18.65) and CLOUDHV.fd / hypervisor-fw (TB_IT_FIRMWARE
// names the file, default CLOUDHV.fd).
package microvm

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"golang.org/x/crypto/ssh"

	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/images"
)

// vmmDir is the device dir of the VM being waited for (for diagnostics).
var vmmDir string

func sshRun(addr, user, password, cmd string) (string, error) {
	cl, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{ssh.Password(password)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		return "", err
	}
	defer cl.Close()
	s, err := cl.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	b, err := s.CombinedOutput(cmd)
	return string(b), err
}

func sshRetry(t *testing.T, addr, user, pw, cmd string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		out, err := sshRun(addr, user, pw, cmd)
		if err == nil {
			return out
		}
		if time.Now().After(deadline) {
			t.Fatalf("ssh %s: %v (%s)", addr, err, out)
		}
		time.Sleep(time.Second)
	}
}

// bannerWait waits for an SSH banner on addr and returns how long it took.
func bannerWait(t *testing.T, addr string, since time.Time) time.Duration {
	t.Helper()
	deadline := time.Now().Add(150 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 4)
			n, _ := c.Read(buf)
			c.Close()
			if n == 4 && string(buf) == "SSH-" {
				return time.Since(since)
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if b, err := os.ReadFile(filepath.Join(vmmDir, "vmm.log")); err == nil {
		t.Logf("console log:\n%s", b)
	}
	if b, err := os.ReadFile(filepath.Join(vmmDir, "console.log")); err == nil {
		t.Logf("console.log:\n%s", b)
	}
	t.Fatalf("no SSH banner from %s", addr)
	return 0
}

func hostLANAddr() string {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() && !strings.HasPrefix(ipn.IP.String(), "10.77.") && ipn.IP.IsPrivate() {
			return ipn.IP.String()
		}
	}
	return ""
}

func TestMicroVM(t *testing.T) {
	dataDir, dl, backend := os.Getenv("TB_IT_DATA_DIR"), os.Getenv("TB_IT_DL"), os.Getenv("TB_IT_BACKEND")
	if dataDir == "" || dl == "" || backend == "" {
		t.Skip("TB_IT_DATA_DIR, TB_IT_DL and TB_IT_BACKEND not set")
	}
	fw := os.Getenv("TB_IT_FIRMWARE")
	if fw == "" {
		fw = "CLOUDHV.fd"
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	img, err := images.New(filepath.Join(dataDir, "images"), log)
	if err != nil {
		t.Fatal(err)
	}
	// Make the cloud image available as a "local:" image.
	imgName := "debian-13-genericcloud-amd64.qcow2"
	if v := os.Getenv("TB_IT_IMAGE"); v != "" {
		imgName = v
	}
	if _, err := os.Stat(filepath.Join(dataDir, "images", imgName)); err != nil {
		if err := os.Symlink(filepath.Join(dl, imgName), filepath.Join(dataDir, "images", imgName)); err != nil {
			t.Fatal(err)
		}
	}
	drv, err := New(driver.Env{NodeName: "it", DataDir: dataDir, Images: img, Log: log}, Config{Backend: backend})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if c := drv.Capabilities(ctx); !c.Healthy {
		t.Fatalf("driver unhealthy: %s", c.Message)
	} else {
		t.Logf("capabilities: backends %v", c.Backends)
	}

	b := make([]byte, 6)
	rand.Read(b)
	id := "it-" + hex.EncodeToString(b)
	id2 := id + "-b"
	pwb := make([]byte, 8)
	rand.Read(pwb)
	pw := hex.EncodeToString(pwb)
	params := map[string]string{"microvm.kernel": filepath.Join(dl, "vmlinux-6.18.65")}
	if backend == CloudHypervisor {
		params["microvm.firmware"] = filepath.Join(dl, fw)
		if os.Getenv("TB_IT_BOOT") == "kernel" {
			params["microvm.boot"] = "kernel"
		}
	}
	mkSpec := func(id string) *agentv1.DeviceSpec {
		return &agentv1.DeviceSpec{
			DeviceId: id, Hostname: "tb-it-mvm", Driver: "microvm", Revision: 1, Power: agentv1.PowerState_POWER_STATE_RUNNING,
			Template: &agentv1.TemplateSpec{Id: "debian-13", Family: "linux", GuestProfile: "cloud-init", Readiness: "ssh", DefaultUser: "tossbox",
				Image: &agentv1.ImageSpec{Url: "local:" + imgName, Format: "qcow2"}, Params: params},
			Resources: &agentv1.Resources{Vcpus: 1, CpuCapPercent: 50, RamMb: 512, StorageGb: 4},
			Services:  []*agentv1.ServiceSpec{{Name: "ssh", InternalPort: 22, Username: "tossbox", Password: pw}},
		}
	}
	spec := mkSpec(id)
	report := func(s agentv1.DeviceState, m string) { t.Logf("report: %s %s", s, m) }
	t.Cleanup(func() {
		if os.Getenv("TB_IT_KEEP") != "" {
			return
		}
		_ = drv.Destroy(context.Background(), id)
		_ = drv.Destroy(context.Background(), id2)
	})

	// --- create + boot ---
	t0 := time.Now()
	if err := drv.Ensure(ctx, spec, report); err != nil {
		t.Fatal(err)
	}
	st, _ := drv.Status(ctx, id)
	t.Logf("Ensure (create + start VMM) took %s; state %s ip %s", time.Since(t0).Round(time.Millisecond), st.State, st.InternalIp)
	if st.State != agentv1.DeviceState_DEVICE_STATE_RUNNING || st.InternalIp == "" {
		t.Fatalf("unexpected status %+v", st)
	}
	addr := st.InternalIp + ":22"
	vmmDir = drv.deviceDir(id)
	// Boot time of an already created device is measured below (restart).
	took := bannerWait(t, addr, t0)
	t.Logf("first boot (incl. create): SSH banner %s after Ensure start", took.Round(time.Millisecond))
	out := sshRetry(t, addr, "tossbox", pw, "hostname; sudo -n true && echo sudo-ok; uname -r; free -m | sed -n 2p; ip -4 -br a show eth0", 2*time.Minute)
	t.Logf("guest: %s", strings.ReplaceAll(strings.TrimSpace(out), "\n", " | "))
	if !strings.Contains(out, "tb-it-mvm") || !strings.Contains(out, "sudo-ok") {
		t.Fatalf("unexpected ssh output %q", out)
	}
	if s, _ := drv.Status(ctx, id); s.MemoryUsedMb == 0 {
		t.Errorf("no memory usage reported: %+v", s)
	} else {
		t.Logf("status: rss %d MB, storage %d MB", s.MemoryUsedMb, s.StorageUsedMb)
	}

	// --- network policy ---
	canReach := func(hostport string) bool {
		host, port, _ := strings.Cut(hostport, ":")
		o, _ := sshRun(addr, "tossbox", pw, fmt.Sprintf("timeout 4 bash -c 'echo > /dev/tcp/%s/%s' && echo REACH", host, port))
		return strings.Contains(o, "REACH")
	}
	if !canReach("1.1.1.1:443") {
		t.Errorf("internet policy: 1.1.1.1:443 not reachable")
	}
	if lan := hostLANAddr(); lan != "" {
		if canReach(lan + ":22") {
			t.Errorf("internet policy: guest reached the node's own address %s", lan)
		}
		t.Logf("private/host address %s blocked from the guest: %v", lan, !canReach(lan+":22"))
	}
	off := mkSpec(id)
	off.NetworkPolicy, off.Revision = driver.PolicyOffline, 2
	if err := drv.Ensure(ctx, off, report); err != nil {
		t.Fatal(err)
	}
	if canReach("1.1.1.1:443") {
		t.Errorf("offline policy: 1.1.1.1:443 still reachable")
	}
	if _, err := sshRun(addr, "tossbox", pw, "true"); err != nil {
		t.Errorf("offline device not reachable by the agent: %v", err)
	}
	if err := drv.Ensure(ctx, spec, report); err != nil {
		t.Fatal(err)
	}
	if !canReach("1.1.1.1:443") {
		t.Errorf("back to internet policy: 1.1.1.1:443 not reachable")
	}

	// --- agent restart: a new driver instance adopts the running VMM ---
	pidBefore := readPid(drv.deviceDir(id))
	drv2, err := New(driver.Env{NodeName: "it", DataDir: dataDir, Images: img, Log: log}, Config{Backend: backend})
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := drv2.Status(ctx, id); s.State != agentv1.DeviceState_DEVICE_STATE_RUNNING || s.InternalIp != st.InternalIp {
		t.Fatalf("restarted driver doesn't see the running device: %+v", s)
	}
	if list, _ := drv2.List(ctx); len(list) != 1 {
		t.Fatalf("restarted driver lists %d devices", len(list))
	}
	if err := drv2.Ensure(ctx, spec, report); err != nil {
		t.Fatal(err)
	}
	if pid := readPid(drv.deviceDir(id)); pid != pidBefore {
		t.Fatalf("Ensure after an agent restart restarted the VMM (pid %d -> %d)", pidBefore, pid)
	}
	t.Logf("adopted running VMM pid %d after driver restart", pidBefore)

	// --- backup (VM running, paused while copying) / restore ---
	sshRetry(t, addr, "tossbox", pw, "echo before > /var/tmp/marker && sync", time.Minute)
	bdir := filepath.Join(dataDir, "backup1")
	_ = os.RemoveAll(bdir)
	os.MkdirAll(bdir, 0o750)
	bk := driver.Backup{ID: "b1", Dir: bdir}
	t1 := time.Now()
	if _, err := drv.CreateBackup(ctx, spec, bk, func(m string) { t.Log("backup: " + m) }); err != nil {
		t.Fatal(err)
	}
	t.Logf("backup of the running device took %s", time.Since(t1).Round(time.Millisecond))
	if out, err := sshRun(addr, "tossbox", pw, "cat /var/tmp/marker; echo after >> /var/tmp/marker; sync"); err != nil {
		t.Fatalf("device not usable after backup resume: %v", err)
	} else {
		t.Logf("resumed after backup: %q", strings.TrimSpace(out))
	}
	if err := drv.RestoreBackup(ctx, spec, bk, func(m string) { t.Log("restore: " + m) }); err != nil {
		t.Fatal(err)
	}
	if s, _ := drv.Status(ctx, id); s.State != agentv1.DeviceState_DEVICE_STATE_STOPPED {
		t.Fatalf("after restore the device must be stopped, is %s", s.State)
	}
	t2 := time.Now()
	if err := drv.Ensure(ctx, spec, report); err != nil {
		t.Fatal(err)
	}
	t.Logf("restart after restore: SSH banner %s after Ensure start", bannerWait(t, addr, t2).Round(time.Millisecond))
	if out := sshRetry(t, addr, "tossbox", pw, "cat /var/tmp/marker", time.Minute); strings.TrimSpace(out) != "before" {
		t.Fatalf("restore: marker is %q, want before", out)
	}

	// --- stop (graceful), disk resize while stopped ---
	t3 := time.Now()
	stopped := mkSpec(id)
	stopped.Power, stopped.Revision = agentv1.PowerState_POWER_STATE_STOPPED, 3
	if err := drv.Ensure(ctx, stopped, report); err != nil {
		t.Fatal(err)
	}
	if s, _ := drv.Status(ctx, id); s.State != agentv1.DeviceState_DEVICE_STATE_STOPPED {
		t.Fatalf("state after stop: %s", s.State)
	}
	t.Logf("graceful stop took %s", time.Since(t3).Round(time.Millisecond))
	grown := mkSpec(id)
	grown.Resources = &agentv1.Resources{Vcpus: 2, CpuCapPercent: 50, RamMb: 640, StorageGb: 6}
	if err := drv.Resize(ctx, grown, driver.ResizeRequest{CPURAM: true, Disk: true}); err != nil {
		t.Fatal(err)
	}
	if r, _ := drv.AppliedResources(ctx, id); r.StorageGb != 6 || r.Vcpus != 2 || r.RamMb != 640 {
		t.Fatalf("applied resources %+v", r)
	}

	// --- export-style round trip: new device from the backup (new IP) ---
	exp, err := drv.ExportBackup(ctx, spec, bk, t.TempDir(), func(string) {})
	if err != nil || exp.MinStorageGB != 4 {
		t.Fatalf("export: %+v %v", exp, err)
	}
	t.Logf("export: min storage %d GB, params %v", exp.MinStorageGB, exp.Params)
	imgDir := t.TempDir()
	ci, err := drv.CaptureImage(ctx, grown, driver.ImageCapture{ID: "c1", Staging: imgDir}, func(m string) { t.Log("capture: " + m) })
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(ci.Path)
	t.Logf("captured image %s (%s, %d bytes, min %d GB, generalized %v: %s)", filepath.Base(ci.Path), ci.Format, fi.Size(), ci.MinStorageGB, ci.Generalized, ci.Notes)

	if err := drv.Destroy(ctx, id); err != nil {
		t.Fatal(err)
	}
	spec2 := mkSpec(id2)
	imp := filepath.Join(dataDir, "import")
	_ = os.RemoveAll(imp)
	if err := os.CopyFS(imp, os.DirFS(bdir)); err != nil {
		t.Fatal(err)
	}
	if err := drv.ImportBackup(ctx, spec2, imp, &agentv1.ArtifactInfo{Driver: "microvm", Backend: backend}, func(m string) { t.Log("import: " + m) }); err != nil {
		t.Fatal(err)
	}
	t4 := time.Now()
	if err := drv.Ensure(ctx, spec2, report); err != nil {
		t.Fatal(err)
	}
	st2, _ := drv.Status(ctx, id2)
	addr2 := st2.InternalIp + ":22"
	vmmDir = drv.deviceDir(id2)
	t.Logf("imported device %s at %s; SSH banner %s", id2, st2.InternalIp, bannerWait(t, addr2, t4).Round(time.Millisecond))
	if out := sshRetry(t, addr2, "tossbox", pw, "cat /var/tmp/marker; hostname", time.Minute); !strings.HasPrefix(strings.TrimSpace(out), "before") {
		t.Fatalf("import: %q", out)
	}

	// --- destroy, nothing left ---
	if err := drv.Destroy(ctx, id2); err != nil {
		t.Fatal(err)
	}
	for _, i := range []string{id, id2} {
		if _, err := os.Stat(drv.deviceDir(i)); err == nil {
			t.Errorf("device dir of %s left behind", i)
		}
		if s, _ := drv.Status(ctx, i); s.State != agentv1.DeviceState_DEVICE_STATE_DESTROYED {
			t.Errorf("status of %s after destroy: %s", i, s.State)
		}
	}
	if o, _ := exec.Command("ip", "-br", "link").CombinedOutput(); strings.Contains(string(o), tapPrefix) {
		t.Errorf("tap left behind:\n%s", o)
	}
	if o, _ := exec.Command("pgrep", "-af", "firecracker|cloud-hypervisor").CombinedOutput(); strings.Contains(string(o), "vmm.sock") {
		t.Errorf("VMM left behind:\n%s", o)
	}
}
