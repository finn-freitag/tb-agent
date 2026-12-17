//go:build linux

package main

// Firecracker / Cloud Hypervisor microVMs need KVM, TAP devices and
// nftables: Linux only.
import _ "github.com/finn-freitag/tb-agent/internal/driver/microvm"
