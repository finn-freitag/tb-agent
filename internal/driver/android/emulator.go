package android

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/finn-freitag/tb-agent/internal/driver"
	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
)

// EmulatorConfig configures the emulator backend: the official Android
// Emulator (AVD) from the Android SDK, e.g. with Google Play system images.
type EmulatorConfig struct {
	Enabled bool `yaml:"enabled"`
	// SDKRoot is the Android SDK (sdkmanager layout). Missing packages
	// (emulator, system images) are downloaded into it if
	// AcceptAndroidSDKLicense is set. Default <data_dir>/sdk.
	SDKRoot string `yaml:"sdk_root"`
	// AcceptAndroidSDKLicense: the node's admin accepts the Android SDK
	// license terms (https://developer.android.com/studio/terms), which
	// lets the agent download SDK packages from Google's repository.
	AcceptAndroidSDKLicense bool `yaml:"accept_android_sdk_license"`
	// Repository overrides Google's SDK repository base URL (a mirror).
	Repository string `yaml:"repository"`
	// RuntimeDir holds one directory per device (AVD, emulator home, logs).
	RuntimeDir string `yaml:"runtime_dir"`
	// BasePort is instance 1's console port; its adb port is BasePort+1.
	// Instance N uses BasePort+2*(N-1) and the next port.
	BasePort     int `yaml:"base_port"`
	MaxInstances int `yaml:"max_instances"`
	// GPUMode is the emulator's -gpu mode (default swiftshader_indirect,
	// software rendering; "host" uses the host GPU).
	GPUMode   string   `yaml:"gpu_mode"`
	Width     int      `yaml:"width"`
	Height    int      `yaml:"height"`
	DPI       int      `yaml:"dpi"`
	ExtraArgs []string `yaml:"extra_args"`
}

type emulator struct {
	cfg EmulatorConfig
	env driver.Env
	sdk *sdk
	mu  sync.Mutex // serializes instance number allocation
	// start launches the emulator process (overridable in tests).
	start func(dir string, env []string, bin string, args []string, log string) (int, error)
	// unshare is the unshare(1) binary for offline devices ("" = unsupported).
	unshare string
	fwd     *forwarders
	// grace is how long ensure watches a freshly started emulator: it
	// exits within seconds on configuration errors (no KVM, broken AVD,
	// port in use).
	grace time.Duration
}

func newEmulator(env driver.Env, cfg EmulatorConfig) *emulator {
	if cfg.SDKRoot == "" {
		cfg.SDKRoot = filepath.Join(env.DataDir, "sdk")
	}
	if cfg.RuntimeDir == "" {
		cfg.RuntimeDir = filepath.Join(env.DataDir, "emulator")
	}
	if cfg.BasePort == 0 {
		cfg.BasePort = 5554
	}
	if cfg.MaxInstances <= 0 {
		cfg.MaxInstances = 4
	}
	if cfg.GPUMode == "" {
		cfg.GPUMode = "swiftshader_indirect"
	}
	if cfg.Width == 0 {
		cfg.Width = 1080
	}
	if cfg.Height == 0 {
		cfg.Height = 1920
	}
	if cfg.DPI == 0 {
		cfg.DPI = 420
	}
	e := &emulator{cfg: cfg, env: env, sdk: newSDK(cfg.SDKRoot, cfg.Repository, cfg.AcceptAndroidSDKLicense), start: startProcess, fwd: newForwarders(), grace: 5 * time.Second}
	if env.Log != nil {
		e.sdk.logLicenses = func(pkg, license string) {
			env.Log.Info("downloading Android SDK package; license accepted by accept_android_sdk_license", "package", pkg, "license", license)
		}
	}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		e.unshare, _ = exec.LookPath("unshare")
	}
	e.resumeAllPaused()
	return e
}

func (e *emulator) name() string       { return "emulator" }
func (e *emulator) services() []string { return []string{"adb"} }

// offlineSupported: offline devices run in their own network namespace,
// which needs root (unshare, setns for the adb forwarder).
func (e *emulator) offlineSupported() bool { return e.unshare != "" }

func (e *emulator) health(context.Context) error {
	switch runtime.GOOS {
	case "linux":
		if runtime.GOARCH != "amd64" {
			// Google publishes no Linux arm64 build of the emulator.
			return errors.New("the Android Emulator is only available for x86_64 Linux hosts (and macOS)")
		}
		f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
		if err != nil {
			return fmt.Errorf("KVM not available: %w", err)
		}
		f.Close()
	case "darwin":
	default:
		return fmt.Errorf("the emulator backend does not support %s", runtime.GOOS)
	}
	if _, err := os.Stat(e.sdk.emulatorBin()); err != nil && !e.cfg.AcceptAndroidSDKLicense {
		return fmt.Errorf("%s missing: install the emulator with sdkmanager or set accept_android_sdk_license", e.sdk.emulatorBin())
	}
	return nil
}

var deviceIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

func (e *emulator) dir(id string) string     { return filepath.Join(e.cfg.RuntimeDir, id) }
func (e *emulator) home(id string) string    { return filepath.Join(e.dir(id), "home") }
func (e *emulator) avdHome(id string) string { return filepath.Join(e.dir(id), "avd") }
func avdName(id string) string               { return driver.DomainName(id) }

// avdDir is the AVD content directory (disks, config.ini).
func (e *emulator) avdDir(id string) string { return filepath.Join(e.avdHome(id), avdName(id)+".avd") }

func (e *emulator) instanceNum(id string) (int, error) {
	b, err := os.ReadFile(filepath.Join(e.dir(id), "instance"))
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}

// ports returns instance n's console and adb ports.
func (e *emulator) ports(n int) (console, adb int) {
	console = e.cfg.BasePort + 2*(n-1)
	return console, console + 1
}

// allocate creates the device directory with a free instance number.
func (e *emulator) allocate(id string) (int, error) {
	if !deviceIDRE.MatchString(id) {
		return 0, fmt.Errorf("android: invalid device id %q", id)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if n, err := e.instanceNum(id); err == nil {
		return n, nil
	}
	used := map[int]bool{}
	ids, _ := e.list(context.Background())
	for _, other := range ids {
		if n, err := e.instanceNum(other); err == nil {
			used[n] = true
		}
	}
	n := 0
	for i := 1; i <= e.cfg.MaxInstances; i++ {
		if !used[i] {
			n = i
			break
		}
	}
	if n == 0 {
		return 0, fmt.Errorf("android: all %d emulator instances are in use", e.cfg.MaxInstances)
	}
	if err := os.MkdirAll(e.dir(id), 0o750); err != nil {
		return 0, err
	}
	if err := os.WriteFile(filepath.Join(e.dir(id), "instance"), []byte(strconv.Itoa(n)), 0o640); err != nil {
		return 0, err
	}
	return n, nil
}

// systemImage returns the template's system image package
// (image url "sdk:system-images;android-35;google_apis_playstore;x86_64").
func systemImage(spec *agentv1.DeviceSpec) (sysImage, error) {
	u := spec.GetTemplate().GetImage().GetUrl()
	if !strings.HasPrefix(u, "sdk:") {
		return sysImage{}, fmt.Errorf("the emulator backend needs an image url sdk:system-images;..., got %q", u)
	}
	return parseSysImage(strings.TrimPrefix(u, "sdk:"))
}

// avdConfig renders the AVD's config.ini (pure, unit tested).
func (e *emulator) avdConfig(spec *agentv1.DeviceSpec, img sysImage) string {
	res := spec.GetResources()
	p := spec.GetTemplate().GetParams()
	cpuArch := img.ABI
	switch img.ABI {
	case "arm64-v8a":
		cpuArch = "arm64"
	case "armeabi-v7a":
		cpuArch = "arm"
	}
	ram := res.GetRamMb()
	if ram <= 0 {
		ram = 2048
	}
	cores := res.GetVcpus()
	if cores <= 0 {
		cores = 2
	}
	storage := res.GetStorageGb()
	if storage <= 0 {
		storage = 8
	}
	kv := [][2]string{
		{"AvdId", avdName(spec.DeviceId)},
		{"avd.ini.displayname", avdName(spec.DeviceId)},
		{"avd.ini.encoding", "UTF-8"},
		{"PlayStore.enabled", strconv.FormatBool(img.PlayStore())},
		{"abi.type", img.ABI},
		{"hw.cpu.arch", cpuArch},
		{"hw.cpu.ncore", strconv.Itoa(int(cores))},
		{"hw.ramSize", strconv.FormatInt(ram, 10)},
		{"disk.dataPartition.size", strconv.FormatInt(storage, 10) + "G"},
		{"image.sysdir.1", filepath.ToSlash(img.Dir()) + "/"},
		{"tag.id", img.Tag},
		{"hw.lcd.width", strconv.Itoa(orInt(p["emulator.width"], e.cfg.Width))},
		{"hw.lcd.height", strconv.Itoa(orInt(p["emulator.height"], e.cfg.Height))},
		{"hw.lcd.density", strconv.Itoa(orInt(p["emulator.dpi"], e.cfg.DPI))},
		{"hw.keyboard", "yes"},
		{"hw.gpu.enabled", "yes"},
		{"hw.gpu.mode", e.cfg.GPUMode},
		{"hw.audioInput", "no"},
		{"hw.audioOutput", "no"},
		{"hw.camera.back", "none"},
		{"hw.camera.front", "none"},
		{"hw.sdCard", "no"},
		{"fastboot.forceColdBoot", "yes"},
		{"fastboot.forceFastBoot", "no"},
		{"showDeviceFrame", "no"},
	}
	var b strings.Builder
	for _, x := range kv {
		b.WriteString(x[0] + "=" + x[1] + "\n")
	}
	return b.String()
}

// createAVD writes the AVD files (what avdmanager would create).
func (e *emulator) createAVD(spec *agentv1.DeviceSpec, img sysImage) error {
	id := spec.DeviceId
	if err := os.MkdirAll(e.avdDir(id), 0o750); err != nil {
		return err
	}
	if err := os.MkdirAll(e.home(id), 0o700); err != nil {
		return err
	}
	ini := fmt.Sprintf("avd.ini.encoding=UTF-8\npath=%s\npath.rel=avd/%s.avd\ntarget=%s\n", e.avdDir(id), avdName(id), img.Platform)
	if err := os.WriteFile(filepath.Join(e.avdHome(id), avdName(id)+".ini"), []byte(ini), 0o640); err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(e.avdDir(id), "config.ini"), []byte(e.avdConfig(spec, img)), 0o640)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readAVDConfig parses config.ini.
func readAVDConfig(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m, sc.Err()
}

// setAVDConfig updates keys of config.ini in place, keeping the others.
func setAVDConfig(path string, set map[string]string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	done := map[string]bool{}
	var out []string
	for _, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if k, _, ok := strings.Cut(line, "="); ok {
			if v, ok := set[strings.TrimSpace(k)]; ok {
				line = strings.TrimSpace(k) + "=" + v
				done[strings.TrimSpace(k)] = true
			}
		}
		out = append(out, line)
	}
	for k, v := range set {
		if !done[k] {
			out = append(out, k+"="+v)
		}
	}
	return writeFileAtomic(path, []byte(strings.Join(out, "\n")+"\n"), 0o640)
}

// writeADBKey installs the adb public key the emulator hands to the guest
// (kernel parameter androidboot.qemu.adb.pubkey, read from
// $ANDROID_EMULATOR_HOME/adbkey.pub): the agent's own key, so readiness
// checks can authenticate. The guest accepts only that one key, so users'
// keys from adb_authorized_keys are added by the agent after boot (see
// docs/drivers/android.md).
func (e *emulator) writeADBKey(id string) error {
	if e.env.ADBPublicKey == "" {
		return errors.New("the agent has no adb key")
	}
	return writeFileAtomic(filepath.Join(e.home(id), "adbkey.pub"), []byte(e.env.ADBPublicKey+"\n"), 0o644)
}

// launchArgs builds the emulator command line (pure, unit tested).
func (e *emulator) launchArgs(spec *agentv1.DeviceSpec, n int) []string {
	console, adb := e.ports(n)
	args := []string{
		"-avd", avdName(spec.DeviceId),
		"-ports", strconv.Itoa(console) + "," + strconv.Itoa(adb),
		"-no-window", "-no-audio", "-no-boot-anim", "-no-snapshot", "-no-metrics",
		"-gpu", e.cfg.GPUMode,
	}
	return append(args, e.cfg.ExtraArgs...)
}

// processEnv is the emulator's environment: SDK, per-device AVD and home.
func (e *emulator) processEnv(id string) []string {
	return []string{
		"ANDROID_SDK_ROOT=" + e.cfg.SDKRoot,
		"ANDROID_HOME=" + e.cfg.SDKRoot,
		"ANDROID_AVD_HOME=" + e.avdHome(id),
		"ANDROID_EMULATOR_HOME=" + e.home(id),
		"ANDROID_USER_HOME=" + e.home(id),
		"HOME=" + e.home(id),
	}
}

// startProcess starts bin detached (own session, survives agent restarts
// when the agent's service manager doesn't kill its children), output in log.
func startProcess(dir string, env []string, bin string, args []string, log string) (int, error) {
	lf, err := os.OpenFile(log, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return 0, err
	}
	defer lf.Close()
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.Env = append(cleanEnv(), env...)
	cmd.Stdout, cmd.Stderr = lf, lf
	setSession(cmd)
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	go cmd.Wait() // reap
	return cmd.Process.Pid, nil
}

// cleanEnv is the agent's environment without Android variables that
// would point the emulator at other AVDs or keys.
func cleanEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "ANDROID_") || strings.HasPrefix(kv, "ADB_") || strings.HasPrefix(kv, "HOME=") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// pausedMarker exists while a backup has the emulator's process group
// stopped (SIGSTOP).
func (e *emulator) pausedMarker(id string) string { return filepath.Join(e.dir(id), "paused") }

// resumePaused continues an emulator that a previous agent process left
// frozen by an interrupted backup.
func (e *emulator) resumePaused(id string) {
	marker := e.pausedMarker(id)
	if _, err := os.Stat(marker); err != nil {
		return
	}
	if e.running(id) {
		groupCont(e.pid(id))
		if e.env.Log != nil {
			e.env.Log.Warn("resumed an emulator left paused by an interrupted backup", "device", id)
		}
	}
	os.Remove(marker)
}

func (e *emulator) resumeAllPaused() {
	ids, _ := e.list(context.Background())
	for _, id := range ids {
		e.resumePaused(id)
	}
}

func (e *emulator) pid(id string) int {
	b, err := os.ReadFile(filepath.Join(e.dir(id), "emulator.pid"))
	if err != nil {
		return 0
	}
	p, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return p
}

// running reports whether the device's emulator process is alive.
func (e *emulator) running(id string) bool {
	p := e.pid(id)
	if p <= 0 || !pidAlive(p) {
		return false
	}
	// Guard against pid reuse (Linux; elsewhere the signal check must do).
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", p))
	if err == nil {
		return strings.Contains(string(b), "\x00"+avdName(id)+"\x00")
	}
	// The process may have exited and been reaped between the signal check
	// and the read: with a usable /proc that means "gone", not "unknown".
	if _, perr := os.Stat("/proc/self/cmdline"); perr == nil {
		return false
	}
	return true
}

func (e *emulator) ensure(ctx context.Context, spec *agentv1.DeviceSpec, report driver.Reporter) error {
	id := spec.DeviceId
	// Validate before the id is used in any path.
	if !deviceIDRE.MatchString(id) {
		return fmt.Errorf("android: invalid device id %q", id)
	}
	e.resumePaused(id)
	if spec.Power == agentv1.PowerState_POWER_STATE_STOPPED {
		if _, err := e.instanceNum(id); err != nil {
			// Not created yet: create it stopped below.
		} else {
			return e.stop(id)
		}
	} else if e.running(id) {
		return nil
	}
	img, err := systemImage(spec)
	if err != nil {
		return err
	}
	policy, err := driver.NetworkPolicy(spec)
	if err != nil {
		return err
	}
	if policy == driver.PolicyOffline && !e.offlineSupported() {
		return errors.New("offline emulator devices need a Linux node with the agent running as root (network namespaces)")
	}
	progress := func(msg string) { report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, msg) }
	if err := e.sdk.ensureEmulator(ctx, progress); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(e.avdDir(id), "config.ini")); err != nil {
		if err := e.sdk.ensureSysImage(ctx, img, progress); err != nil {
			return err
		}
		if _, err := e.allocate(id); err != nil {
			return err
		}
		if err := e.createAVD(spec, img); err != nil {
			e.destroy(ctx, id)
			return err
		}
		if err := os.WriteFile(filepath.Join(e.dir(id), "network"), []byte(policy), 0o640); err != nil {
			return err
		}
	}
	if spec.Power == agentv1.PowerState_POWER_STATE_STOPPED {
		return nil
	}
	n, err := e.instanceNum(id)
	if err != nil {
		return err
	}
	if err := e.writeADBKey(id); err != nil {
		return fmt.Errorf("adb key: %w", err)
	}
	report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Booting Android Emulator")
	bin, args := e.sdk.emulatorBin(), e.launchArgs(spec, n)
	if e.offline(id) {
		bin, args = e.offlineCommand(bin, args)
	}
	logPath := filepath.Join(e.dir(id), "emulator.log")
	pid, err := e.start(e.dir(id), e.processEnv(id), bin, args, logPath)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(e.dir(id), "emulator.pid"), []byte(strconv.Itoa(pid)), 0o640); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(e.grace):
	}
	if !e.running(id) {
		return fmt.Errorf("the emulator exited: %s", logTail(logPath, 1500))
	}
	return nil
}

// offlineCommand wraps the emulator in a fresh network namespace. Such a
// namespace starts with its loopback down, but the emulator's console and
// adb ports listen there, so the wrapper brings lo up before exec.
func (e *emulator) offlineCommand(bin string, args []string) (string, []string) {
	ip := "ip"
	if p, err := exec.LookPath("ip"); err == nil {
		ip = p
	}
	out := []string{"--net", "--", "/bin/sh", "-c", `"$0" link set lo up && exec "$@"`, ip, bin}
	return e.unshare, append(out, args...)
}

// offline reports whether the device was created with the offline policy.
func (e *emulator) offline(id string) bool {
	b, _ := os.ReadFile(filepath.Join(e.dir(id), "network"))
	return strings.TrimSpace(string(b)) == driver.PolicyOffline
}

func logTail(path string, max int) string {
	b, _ := os.ReadFile(path)
	if len(b) > max {
		b = b[len(b)-max:]
	}
	return strings.TrimSpace(string(b))
}

// stop terminates the emulator's process group: SIGTERM (QEMU flushes the
// disks and exits), SIGKILL after 30 s.
func (e *emulator) stop(id string) error { return e.terminate(id, 30*time.Second) }

// kill powers the emulator off right away (SIGKILL).
func (e *emulator) kill(id string) error { return e.terminate(id, 0) }

func (e *emulator) terminate(id string, grace time.Duration) error {
	e.fwd.close(id)
	if !e.running(id) {
		os.Remove(filepath.Join(e.dir(id), "emulator.pid"))
		return nil
	}
	p := e.pid(id)
	// A stopped (paused) group must continue to handle SIGTERM.
	groupCont(p)
	if grace > 0 {
		groupTerm(p)
		deadline := time.Now().Add(grace)
		for e.running(id) && time.Now().Before(deadline) {
			time.Sleep(250 * time.Millisecond)
		}
	}
	if e.running(id) {
		groupKill(p)
		for i := 0; i < 20 && e.running(id); i++ {
			time.Sleep(250 * time.Millisecond)
		}
	}
	if e.running(id) {
		return fmt.Errorf("emulator of %s (pid %d) does not stop", id, p)
	}
	return os.Remove(filepath.Join(e.dir(id), "emulator.pid"))
}

func (e *emulator) destroy(_ context.Context, id string) error {
	if !deviceIDRE.MatchString(id) {
		return nil
	}
	if _, err := os.Stat(e.dir(id)); err != nil {
		return nil
	}
	if err := e.stop(id); err != nil {
		return err
	}
	return os.RemoveAll(e.dir(id))
}

func (e *emulator) list(context.Context) ([]string, error) {
	entries, err := os.ReadDir(e.cfg.RuntimeDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, en := range entries {
		if !en.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(e.cfg.RuntimeDir, en.Name(), "instance")); err == nil {
			ids = append(ids, en.Name())
		}
	}
	return ids, nil
}

func (e *emulator) status(_ context.Context, id string) (*agentv1.DeviceStatus, error) {
	if !deviceIDRE.MatchString(id) {
		return nil, nil
	}
	if _, err := e.instanceNum(id); err != nil {
		return nil, nil
	}
	st := &agentv1.DeviceStatus{DeviceId: id, UpdatedUnix: time.Now().Unix(), StorageUsedMb: dirUsage(e.dir(id)) >> 20}
	switch {
	case e.running(id):
		st.State = agentv1.DeviceState_DEVICE_STATE_RUNNING
		st.InternalIp = "127.0.0.1" // services resolve via serviceEndpoint
	case func() bool { _, err := os.Stat(filepath.Join(e.avdDir(id), "config.ini")); return err != nil }():
		st.State = agentv1.DeviceState_DEVICE_STATE_PROVISIONING
	default:
		st.State = agentv1.DeviceState_DEVICE_STATE_STOPPED
	}
	return st, nil
}

// serviceEndpoint maps adb to the instance's adb port on the host, or for
// offline devices to a forwarder into the device's network namespace.
func (e *emulator) serviceEndpoint(_ context.Context, id, service string) (string, bool) {
	n, err := e.instanceNum(id)
	if err != nil {
		return "", false
	}
	if service != "adb" || !e.running(id) {
		return "", true
	}
	_, adb := e.ports(n)
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(adb))
	if !e.offline(id) {
		return target, true
	}
	ep, err := e.fwd.endpoint(id, e.pid(id), target)
	if err != nil {
		if e.env.Log != nil {
			e.env.Log.Warn("adb forwarder into the device's network namespace", "device", id, "err", err)
		}
		return "", true
	}
	return ep, true
}
