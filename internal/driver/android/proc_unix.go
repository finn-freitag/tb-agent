//go:build !windows

package android

import (
	"os/exec"
	"syscall"
)

// Process-group helpers for the emulator (Unix only; the emulator driver is
// never enabled on Windows hosts).

func setSession(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

func pidAlive(p int) bool { return syscall.Kill(p, 0) == nil }

func groupStop(p int) error { return syscall.Kill(-p, syscall.SIGSTOP) }

func groupCont(p int) { _ = syscall.Kill(-p, syscall.SIGCONT) }

func groupTerm(p int) { _ = syscall.Kill(-p, syscall.SIGTERM) }

func groupKill(p int) { _ = syscall.Kill(-p, syscall.SIGKILL) }
