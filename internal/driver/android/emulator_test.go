package android

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/finn-freitag/tb-agent/internal/driver"
	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
)

const playImage = "sdk:system-images;android-35;google_apis_playstore;x86_64"

func emuSpec(id string) *agentv1.DeviceSpec {
	s := spec("emulator")
	s.DeviceId = id
	s.Template.Image = &agentv1.ImageSpec{Url: playImage, Format: "dir"}
	s.Template.Params["emulator.dpi"] = "320"
	s.Services = s.Services[:1]
	return s
}

// fakeSDK creates an SDK root whose "emulator" is a shell script that
// sleeps (its command line still holds the AVD name).
func fakeSDK(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "emulator"), 0o755)
	if err := os.WriteFile(filepath.Join(root, "emulator", "emulator"), []byte("#!/bin/sh\necho \"$@\" > \"$ANDROID_EMULATOR_HOME/args\"\nsleep 60\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	img := filepath.Join(root, "system-images", "android-35", "google_apis_playstore", "x86_64")
	os.MkdirAll(img, 0o755)
	os.WriteFile(filepath.Join(img, "system.img"), []byte("img"), 0o644)
	return root
}

func newTestEmulator(t *testing.T, cfg EmulatorConfig) (*Driver, *emulator) {
	t.Helper()
	cfg.Enabled = true
	if cfg.SDKRoot == "" {
		cfg.SDKRoot = fakeSDK(t)
	}
	d, err := New(driver.Env{DataDir: t.TempDir(), ADBPublicKey: "AGENTKEY tossbox-agent@n1"}, Config{Emulator: cfg})
	if err != nil {
		t.Fatal(err)
	}
	e := d.backends["emulator"].(*emulator)
	e.grace = 200 * time.Millisecond
	t.Cleanup(func() {
		ids, _ := e.list(context.Background())
		for _, id := range ids {
			e.kill(id)
		}
	})
	return d, e
}

func TestEmulatorConfigAndArgs(t *testing.T) {
	_, e := newTestEmulator(t, EmulatorConfig{BasePort: 5600, ExtraArgs: []string{"-verbose"}})
	s := emuSpec("a1")
	img, err := systemImage(s)
	if err != nil {
		t.Fatal(err)
	}
	ini := e.avdConfig(s, img)
	for _, want := range []string{"AvdId=tb-a1\n", "PlayStore.enabled=true\n", "abi.type=x86_64\n", "hw.cpu.arch=x86_64\n", "hw.cpu.ncore=2\n",
		"hw.ramSize=3072\n", "disk.dataPartition.size=8G\n", "image.sysdir.1=system-images/android-35/google_apis_playstore/x86_64/\n",
		"hw.lcd.density=320\n", "hw.lcd.width=1080\n", "hw.gpu.mode=swiftshader_indirect\n", "fastboot.forceColdBoot=yes\n"} {
		if !strings.Contains(ini, want) {
			t.Errorf("config.ini lacks %q:\n%s", want, ini)
		}
	}
	arm, _ := parseSysImage("system-images;android-36;google_apis_playstore;arm64-v8a")
	if ini := e.avdConfig(s, arm); !strings.Contains(ini, "hw.cpu.arch=arm64\n") || !strings.Contains(ini, "abi.type=arm64-v8a\n") {
		t.Error(ini)
	}
	args := strings.Join(e.launchArgs(s, 2), " ")
	if args != "-avd tb-a1 -ports 5602,5603 -no-window -no-audio -no-boot-anim -no-snapshot -no-metrics -gpu swiftshader_indirect -verbose" {
		t.Error(args)
	}
	if _, err := systemImage(spec("emulator")); err == nil {
		t.Error("docker:// image accepted")
	}
}

func TestEmulatorLifecycle(t *testing.T) {
	d, e := newTestEmulator(t, EmulatorConfig{MaxInstances: 2})
	ctx := context.Background()
	report := func(agentv1.DeviceState, string) {}

	caps := d.Capabilities(ctx)
	if !caps.Healthy && !strings.Contains(caps.Message, "KVM") {
		t.Fatalf("%+v", caps)
	}
	if err := d.Ensure(ctx, emuSpec("a1"), report); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(e.home("a1"), "adbkey.pub")); err != nil || string(b) != "AGENTKEY tossbox-agent@n1\n" {
		t.Fatalf("adbkey.pub = %q, %v", b, err)
	}
	ini, err := os.ReadFile(filepath.Join(e.avdHome("a1"), "tb-a1.ini"))
	if err != nil || !strings.Contains(string(ini), "path="+e.avdDir("a1")+"\n") || !strings.Contains(string(ini), "target=android-35") {
		t.Fatal(string(ini), err)
	}
	st, _ := d.Status(ctx, "a1")
	if st.State != agentv1.DeviceState_DEVICE_STATE_RUNNING || st.InternalIp != "127.0.0.1" {
		t.Fatal(st)
	}
	if ep, ok := d.ServiceEndpoint(ctx, "a1", "adb"); !ok || ep != "127.0.0.1:5555" {
		t.Fatal("adb endpoint", ep, ok)
	}
	if ep, ok := d.ServiceEndpoint(ctx, "a1", "vnc"); !ok || ep != "" {
		t.Fatal("vnc must be unavailable", ep, ok)
	}
	// Idempotent while running.
	pid := e.pid("a1")
	if err := d.Ensure(ctx, emuSpec("a1"), report); err != nil || e.pid("a1") != pid {
		t.Fatal("restarted a running emulator", err)
	}
	// The process got the per-device environment and arguments.
	waitFor(t, func() bool { _, err := os.Stat(filepath.Join(e.home("a1"), "args")); return err == nil })
	if b, _ := os.ReadFile(filepath.Join(e.home("a1"), "args")); !strings.HasPrefix(string(b), "-avd tb-a1 -ports 5554,5555 ") {
		t.Fatal(string(b))
	}

	s2 := emuSpec("a2")
	if err := d.Ensure(ctx, s2, report); err != nil {
		t.Fatal(err)
	}
	if ep, _ := d.ServiceEndpoint(ctx, "a2", "adb"); ep != "127.0.0.1:5557" {
		t.Error("instance 2", ep)
	}
	if err := d.Ensure(ctx, emuSpec("a3"), report); err == nil || !strings.Contains(err.Error(), "instances") {
		t.Error("expected no free instance", err)
	}

	// Stop, resize offline, start.
	s := emuSpec("a1")
	s.Power = agentv1.PowerState_POWER_STATE_STOPPED
	if err := d.Ensure(ctx, s, report); err != nil {
		t.Fatal(err)
	}
	if st, _ := d.Status(ctx, "a1"); st.State != agentv1.DeviceState_DEVICE_STATE_STOPPED {
		t.Fatal(st)
	}
	if ep, ok := d.ServiceEndpoint(ctx, "a1", "adb"); !ok || ep != "" {
		t.Fatal("stopped device must be unreachable", ep)
	}
	if rc := d.ResizeCapabilities(); !rc.GetCpuRam() || rc.GetDisk() || rc.GetCpuRamLive() {
		t.Fatal(rc)
	}
	have, err := d.AppliedResources(ctx, "a1")
	if err != nil || have.Vcpus != 2 || have.RamMb != 3072 || have.StorageGb != 8 {
		t.Fatal(have, err)
	}
	s.Resources = &agentv1.Resources{Vcpus: 3, RamMb: 4096, StorageGb: 8}
	if err := d.Resize(ctx, s, driver.ResizeRequest{CPURAM: true}); err != nil {
		t.Fatal(err)
	}
	if have, _ := d.AppliedResources(ctx, "a1"); have.Vcpus != 3 || have.RamMb != 4096 {
		t.Fatal(have)
	}
	if err := d.Resize(ctx, s2, driver.ResizeRequest{CPURAM: true, Live: true}); err == nil {
		t.Fatal("live resize accepted")
	}
	if r, _ := d.AppliedResources(ctx, "unknown"); r != nil {
		t.Fatal("unknown device", r)
	}

	s.Power = agentv1.PowerState_POWER_STATE_RUNNING
	if err := d.Ensure(ctx, s, report); err != nil {
		t.Fatal(err)
	}
	if l, _ := d.List(ctx); len(l) != 2 {
		t.Fatal(l)
	}
	for _, id := range []string{"a1", "a2"} {
		if err := d.Destroy(ctx, id); err != nil {
			t.Fatal(err)
		}
		if st, _ := d.Status(ctx, id); st.State != agentv1.DeviceState_DEVICE_STATE_DESTROYED {
			t.Fatal(st)
		}
	}
}

func TestEmulatorStartFailure(t *testing.T) {
	sdk := fakeSDK(t)
	os.WriteFile(filepath.Join(sdk, "emulator", "emulator"), []byte("#!/bin/sh\necho 'PANIC: Missing emulator engine' >&2\nexit 1\n"), 0o755)
	d, _ := newTestEmulator(t, EmulatorConfig{SDKRoot: sdk})
	err := d.Ensure(context.Background(), emuSpec("a1"), func(agentv1.DeviceState, string) {})
	if err == nil || !strings.Contains(err.Error(), "Missing emulator engine") {
		t.Fatal(err)
	}
}

func TestEmulatorRejects(t *testing.T) {
	d, e := newTestEmulator(t, EmulatorConfig{SDKRoot: t.TempDir()})
	ctx := context.Background()
	report := func(agentv1.DeviceState, string) {}
	// No SDK and no license acceptance: clear error, nothing downloaded.
	if err := d.Ensure(ctx, emuSpec("a1"), report); err == nil || !strings.Contains(err.Error(), "accept_android_sdk_license") {
		t.Fatal(err)
	}
	if c := d.Capabilities(ctx); c.Healthy {
		t.Fatal("healthy without emulator binary", c)
	}
	gpu := emuSpec("a2")
	gpu.Resources.Gpus = 1
	if err := d.Ensure(ctx, gpu, report); err == nil || !strings.Contains(err.Error(), "GPU") {
		t.Fatal(err)
	}
	e.unshare = ""
	off := emuSpec("a3")
	off.NetworkPolicy = driver.PolicyOffline
	if err := d.Ensure(ctx, off, report); err == nil || !strings.Contains(err.Error(), "offline") {
		t.Fatal(err)
	}
	bad := emuSpec("../x")
	if err := e.destroy(ctx, bad.DeviceId); err != nil {
		t.Fatal(err)
	}
}

func TestEmulatorBackupRestore(t *testing.T) {
	d, e := newTestEmulator(t, EmulatorConfig{})
	ctx := context.Background()
	s := emuSpec("a1")
	if err := d.Ensure(ctx, s, func(agentv1.DeviceState, string) {}); err != nil {
		t.Fatal(err)
	}
	disk := filepath.Join(e.avdDir("a1"), "userdata-qemu.img.qcow2")
	os.WriteFile(disk, []byte("v1"), 0o640)
	if !d.BackupsSupported() {
		t.Fatal("backups not supported")
	}
	b := driver.Backup{ID: "b1", Dir: t.TempDir()}
	// Running device: paused while copying and continued afterwards.
	if _, err := d.CreateBackup(ctx, s, b, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if !e.running("a1") {
		t.Fatal("device not running after backup")
	}
	os.WriteFile(disk, []byte("v2"), 0o640)
	if err := d.RestoreBackup(ctx, s, b, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if e.running("a1") {
		t.Fatal("restore must power the device off")
	}
	if got, _ := os.ReadFile(disk); string(got) != "v1" {
		t.Fatalf("restored %q", got)
	}
	if _, err := os.Stat(filepath.Join(e.avdDir("a1"), "config.ini")); err != nil {
		t.Fatal(err)
	}
}

func TestForwarder(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("setns needs root")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			c.Write([]byte("CNXN"))
			c.Close()
		}
	}()
	f := newForwarders()
	ep, err := f.endpoint("a1", os.Getpid(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer f.close("a1")
	c, err := net.Dial("tcp", ep)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(c)
	if string(b) != "CNXN" {
		t.Fatalf("%q", b)
	}
	if ep2, _ := f.endpoint("a1", os.Getpid(), ln.Addr().String()); ep2 != ep {
		t.Fatal("forwarder not reused", ep, ep2)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timeout")
}

func TestOfflineCommand(t *testing.T) {
	e := &emulator{unshare: "/usr/bin/unshare"}
	bin, args := e.offlineCommand("/sdk/emulator/emulator", []string{"-avd", "x"})
	if bin != "/usr/bin/unshare" || args[0] != "--net" {
		t.Fatalf("%s %v", bin, args)
	}
	// Brings loopback up, then execs the emulator with its arguments.
	got := strings.Join(args[len(args)-3:], " ")
	if got != "/sdk/emulator/emulator -avd x" || !strings.Contains(strings.Join(args, " "), "link set lo up") {
		t.Fatalf("%v", args)
	}
}

func procState(t *testing.T, pid int) string {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Skip("needs /proc")
	}
	s := string(b)
	return s[strings.LastIndex(s, ")")+2:][:1]
}

// An agent that died between SIGSTOP and SIGCONT of a backup must not leave
// the emulator frozen: the next agent resumes it.
func TestEmulatorResumesPausedAfterAgentRestart(t *testing.T) {
	d, e := newTestEmulator(t, EmulatorConfig{})
	if err := d.Ensure(context.Background(), emuSpec("a1"), func(agentv1.DeviceState, string) {}); err != nil {
		t.Fatal(err)
	}
	p := e.pid("a1")
	if err := os.WriteFile(e.pausedMarker("a1"), []byte(fmt.Sprint(p)), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := groupStop(p); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return procState(t, p) == "T" })
	e2 := newEmulator(e.env, e.cfg) // "agent restart"
	waitFor(t, func() bool { return procState(t, p) != "T" })
	if _, err := os.Stat(e.pausedMarker("a1")); err == nil {
		t.Error("marker left behind")
	}
	if !e2.running("a1") {
		t.Error("emulator not running")
	}
}

// A device id is validated before it is used in any path, also for stopped
// devices.
func TestEmulatorEnsureValidatesIDFirst(t *testing.T) {
	d, _ := newTestEmulator(t, EmulatorConfig{})
	for _, id := range []string{"../x", "a/b", ".hidden", ""} {
		s := emuSpec(id)
		s.Power = agentv1.PowerState_POWER_STATE_STOPPED
		if err := d.Ensure(context.Background(), s, func(agentv1.DeviceState, string) {}); err == nil {
			t.Errorf("id %q accepted", id)
		}
	}
}

// A reaped process must read as stopped even though the pid file remains
// (the process can vanish between the signal check and the /proc read).
func TestEmulatorRunningAfterExit(t *testing.T) {
	_, e := newTestEmulator(t, EmulatorConfig{})
	cmd := exec.Command("/bin/sh", "-c", "exit 0", "x", "-avd", "tb-a1")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(e.dir("a1"), 0o755)
	os.WriteFile(filepath.Join(e.dir("a1"), "emulator.pid"), []byte(strconv.Itoa(cmd.Process.Pid)), 0o640)
	if e.running("a1") {
		t.Fatal("exited process reported as running")
	}
}
