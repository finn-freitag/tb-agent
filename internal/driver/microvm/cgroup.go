//go:build linux

package microvm

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// cgroup v2: every device's VMM runs in <root>/<device>/ (a top-level
// cgroup outside the agent's service unit), with cpu.max = cap% of the node's
// CPUs if the device has a cap. The own cgroup is also what lets VMMs survive
// an agent restart: systemd kills the processes of the agent's unit cgroup
// when it stops the service (KillMode=control-group), not those of other
// cgroups. Best effort: without a writable cgroup v2 hierarchy (containers,
// cgroup v1) devices stay in the agent's cgroup, run uncapped and the driver
// says so in the device message; the service unit must then say
// KillMode=process (deploy/tb-agent.service does).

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

// applyCgroup puts pid into the device's own cgroup and applies the CPU cap
// (if any). The VMM is moved first: even if the cap can't be applied it no
// longer belongs to the agent's unit.
func applyCgroup(root, id string, pid int, capPct int32, cores int) error {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return fmt.Errorf("cgroup %s: %w", root, err)
	}
	capped := capPct > 0 && capPct < 100
	if capped {
		// The cpu controller has to be delegated to the children.
		if sub, err := os.ReadFile(filepath.Join(root, "cgroup.subtree_control")); err == nil && !strings.Contains(string(sub), "cpu") {
			_ = os.WriteFile(filepath.Join(root, "cgroup.subtree_control"), []byte("+cpu"), 0o644)
		}
	}
	dir := filepath.Join(root, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("cgroup %s: %w", dir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o644); err != nil {
		return fmt.Errorf("cgroup %s: %w", dir, err)
	}
	if !capped {
		return nil
	}
	if err := os.WriteFile(filepath.Join(dir, "cpu.max"), []byte(cpuMax(capPct, cores)), 0o644); err != nil {
		return fmt.Errorf("cgroup cpu.max (cpu controller not delegated?): %w", err)
	}
	return nil
}

func removeCgroup(root, id string) {
	_ = os.Remove(filepath.Join(root, id))
}
