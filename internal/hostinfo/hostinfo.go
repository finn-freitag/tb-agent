// Package hostinfo reports host hardware and usage.
package hostinfo

import "runtime"

// Arch returns the host architecture in Tossbox notation ("x86_64", "arm64").
func Arch() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64"
	default:
		return runtime.GOARCH
	}
}

// OS returns "linux", "darwin" or "windows".
func OS() string { return runtime.GOOS }

// Cores returns the number of logical CPUs.
func Cores() int32 { return int32(runtime.NumCPU()) }
