//go:build linux

package microvm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Every device runs one VMM process in its own session. The pid is kept in
// <device dir>/vmm.pid; after an agent restart the process is adopted again
// if the pid file points at a live process whose command line still names
// the device's API socket.

func pidFile(dir string) string  { return filepath.Join(dir, "vmm.pid") }
func sockFile(dir string) string { return filepath.Join(dir, "vmm.sock") }
func logFile(dir string) string  { return filepath.Join(dir, "vmm.log") }

// readPid returns the VMM pid of a device dir, 0 if it isn't running.
func readPid(dir string) int {
	b, err := os.ReadFile(pidFile(dir))
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		return 0
	}
	if !isVMM(pid, sockFile(dir)) {
		return 0
	}
	return pid
}

// isVMM reports whether pid is a live (non-zombie) process whose command
// line contains the socket path.
func isVMM(pid int, sock string) bool {
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || !strings.Contains(string(cmdline), sock) {
		return false
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	return procState(string(stat)) != 'Z'
}

// alive reports whether pid exists and is not a zombie.
func alive(pid int) bool {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	return err == nil && procState(string(stat)) != 'Z'
}

// procState extracts the state letter of /proc/<pid>/stat ("pid (comm) S ...").
func procState(stat string) byte {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 || i+2 >= len(stat) {
		return 0
	}
	return stat[i+2]
}

// procTimes returns user+system CPU time of pid in nanoseconds.
func procTimes(pid int) (float64, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, false
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(s[i+2:])
	if len(f) < 13 {
		return 0, false
	}
	ut, _ := strconv.ParseFloat(f[11], 64)
	st, _ := strconv.ParseFloat(f[12], 64)
	return (ut + st) * 1e9 / 100, true // clock ticks (USER_HZ is 100 on Linux)
}

// procRSSMB returns the resident memory of pid in MiB.
func procRSSMB(pid int) int64 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "VmRSS:"); ok {
			kb, _ := strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "kB")), 10, 64)
			return kb >> 10
		}
	}
	return 0
}

// spawn starts the VMM detached from the agent (own session, stdout and
// stderr into vmm.log which also receives the guest's serial console for
// Firecracker) and writes the pid file.
func spawn(bin string, args []string, dir string) (int, error) {
	logf, err := os.OpenFile(logFile(dir), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	defer logf.Close()
	_ = os.Remove(sockFile(dir))
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.Stdin = nil
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	// Reap the child when it exits (adopted processes are reaped by init).
	go func() { _ = cmd.Wait() }()
	if err := os.WriteFile(pidFile(dir), []byte(strconv.Itoa(pid)+"\n"), 0o600); err != nil {
		_ = cmd.Process.Kill()
		return 0, err
	}
	return pid, nil
}

// waitAPI waits until the VMM's API answers or the process died.
func waitAPI(ctx context.Context, b vmmBackend, dir string, pid int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		// Not isVMM: between fork and exec the command line is still the agent's.
		if !alive(pid) {
			return fmt.Errorf("the VMM exited right after starting: %s", tailLog(dir))
		}
		if _, err := os.Stat(sockFile(dir)); err == nil {
			if err := b.ping(ctx, sockFile(dir)); err == nil {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return errors.New("the VMM's API socket did not come up")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// tailLog returns the last bytes of the VMM log for error messages.
func tailLog(dir string) string {
	b, err := os.ReadFile(logFile(dir))
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(b))
	if len(s) > 400 {
		s = "..." + s[len(s)-400:]
	}
	return s
}

// waitExit waits until the process is gone, up to timeout.
func waitExit(ctx context.Context, dir string, pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for isVMM(pid, sockFile(dir)) {
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(50 * time.Millisecond):
		}
	}
	return true
}

// killVMM ends the VMM: SIGTERM first (the VMMs clean up their sockets and
// stop the guest), then SIGKILL.
func killVMM(ctx context.Context, dir string, pid int) {
	if pid <= 1 {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
	if waitExit(ctx, dir, pid, 3*time.Second) {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	waitExit(context.WithoutCancel(ctx), dir, pid, 5*time.Second)
}
