package config

import (
	"os"
	"path/filepath"
	"runtime"
)

// programData is %ProgramData% on Windows (C:\ProgramData if unset).
func programData() string {
	if v := os.Getenv("ProgramData"); v != "" {
		return v
	}
	return `C:\ProgramData`
}

// DefaultDataDir is the data_dir default: /var/lib/tb-agent, or
// %ProgramData%\tb-agent on Windows.
func DefaultDataDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(programData(), "tb-agent")
	}
	return "/var/lib/tb-agent"
}

// DefaultPath is the default config file: /etc/tb-agent/node.yaml, or
// %ProgramData%\tb-agent\node.yaml on Windows.
func DefaultPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(programData(), "tb-agent", "node.yaml")
	}
	return "/etc/tb-agent/node.yaml"
}
