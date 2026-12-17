//go:build !windows

package main

import (
	"fmt"
	"os"
)

func runningAsService() bool { return false }

func runService(string) int { return 1 }

func serviceCommand([]string) int {
	fmt.Fprintln(os.Stderr, "tb-agent service: only on Windows (use systemd or launchd, see the README)")
	return 2
}
