//go:build linux

package microvm

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// cgroup v2 CPU cap: every device's VMM runs in <root>/<device>/ with
// cpu.max = cap% of the node's CPUs. Best effort: without a writable cgroup
// v2 hierarchy (containers, cgroup v1) devices run uncapped and the driver
// says so in the device message.

const cgroupPeriod = 100000 // µs

// cpuMax renders cpu.max for a cap in percent of the node (0 = unlimited).
func cpuMax(capPct int32, cores int) string {
	if capPct <= 0 || capPct >= 100 {
		return fmt.Sprintf("max %d", cgroupPeriod)
	}
	if cores < 1 {
		cores = 1
	}
	quota := max(int64(capPct)*int64(cores)*cgroupPeriod/100, 1000)
	return fmt.Sprintf("%d %d", quota, cgroupPeriod)
}

// applyCgroup puts pid into the device's cgroup with the CPU cap.
func applyCgroup(root, id string, pid int, capPct int32, cores int) error {
	if capPct <= 0 || capPct >= 100 {
		removeCgroup(root, id)
		return nil
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return fmt.Errorf("cgroup %s: %w", root, err)
	}
	// The cpu controller has to be delegated to the children.
	if sub, err := os.ReadFile(filepath.Join(root, "cgroup.subtree_control")); err == nil && !strings.Contains(string(sub), "cpu") {
		_ = os.WriteFile(filepath.Join(root, "cgroup.subtree_control"), []byte("+cpu"), 0o644)
	}
	dir := filepath.Join(root, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("cgroup %s: %w", dir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cpu.max"), []byte(cpuMax(capPct, cores)), 0o644); err != nil {
		return fmt.Errorf("cgroup cpu.max (cpu controller not delegated?): %w", err)
	}
	return os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o644)
}

func removeCgroup(root, id string) {
	_ = os.Remove(filepath.Join(root, id))
}
