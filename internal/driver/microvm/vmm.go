//go:build linux

package microvm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// launch is everything a VMM needs to run one device.
type launch struct {
	ID    string
	Dir   string // device directory (config files, socket, console log)
	Sock  string // API socket
	VCPUs int
	RAMMB int64

	Disk     string
	Seed     string // "" = no seed disk
	Tap      string
	MAC      string
	Kernel   string // "" = firmware boot (cloud-hypervisor only)
	Cmdline  string
	Firmware string
	Console  string // serial console log file (cloud-hypervisor)
}

// vmmBackend builds the VMM command line and talks to its API socket.
type vmmBackend interface {
	name() string
	// prepare writes config files into l.Dir and returns the arguments of
	// the VMM process.
	prepare(l launch) ([]string, error)
	// pause freezes the guest (CPU and devices), resume continues it.
	pause(ctx context.Context, sock string) error
	resume(ctx context.Context, sock string) error
	// powerOff asks the guest to shut down; the VMM process exits when it does.
	powerOff(ctx context.Context, sock string) error
	// ping succeeds when the API answers.
	ping(ctx context.Context, sock string) error
}

func backendFor(name string) vmmBackend {
	if name == CloudHypervisor {
		return cloudHypervisor{}
	}
	return firecracker{}
}

// apiCall sends one JSON request to a VMM's unix socket API.
func apiCall(ctx context.Context, sock, method, path string, body any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
		DisableKeepAlives: true,
	}}
	req, err := http.NewRequestWithContext(ctx, method, "http://vmm"+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(out)))
	}
	return nil
}

// firecracker -------------------------------------------------------------

type firecracker struct{}

func (firecracker) name() string { return Firecracker }

func (firecracker) prepare(l launch) ([]string, error) {
	if l.Kernel == "" {
		return nil, fmt.Errorf("firecracker needs a kernel (param microvm.kernel or node config kernel)")
	}
	drives := []map[string]any{{"drive_id": "rootfs", "path_on_host": l.Disk, "is_root_device": false, "is_read_only": false}}
	if l.Seed != "" {
		drives = append(drives, map[string]any{"drive_id": "seed", "path_on_host": l.Seed, "is_root_device": false, "is_read_only": true})
	}
	cfg := map[string]any{
		"boot-source":    map[string]any{"kernel_image_path": l.Kernel, "boot_args": l.Cmdline},
		"drives":         drives,
		"machine-config": map[string]any{"vcpu_count": l.VCPUs, "mem_size_mib": l.RAMMB},
		"network-interfaces": []map[string]any{
			{"iface_id": "eth0", "guest_mac": l.MAC, "host_dev_name": l.Tap},
		},
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(l.Dir, "firecracker.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return nil, err
	}
	return []string{"--api-sock", l.Sock, "--id", "tb-" + l.ID, "--config-file", path}, nil
}

func (firecracker) pause(ctx context.Context, sock string) error {
	return apiCall(ctx, sock, http.MethodPatch, "/vm", map[string]string{"state": "Paused"})
}

func (firecracker) resume(ctx context.Context, sock string) error {
	return apiCall(ctx, sock, http.MethodPatch, "/vm", map[string]string{"state": "Resumed"})
}

// powerOff sends Ctrl+Alt+Del: the guest's init reboots, which makes
// Firecracker (no reboot support) exit.
func (firecracker) powerOff(ctx context.Context, sock string) error {
	return apiCall(ctx, sock, http.MethodPut, "/actions", map[string]string{"action_type": "SendCtrlAltDel"})
}

func (firecracker) ping(ctx context.Context, sock string) error {
	return apiCall(ctx, sock, http.MethodGet, "/", nil)
}

// cloud-hypervisor --------------------------------------------------------

type cloudHypervisor struct{}

func (cloudHypervisor) name() string { return CloudHypervisor }

func (cloudHypervisor) prepare(l launch) ([]string, error) {
	args := []string{
		"--api-socket", "path=" + l.Sock,
		"--cpus", "boot=" + strconv.Itoa(l.VCPUs),
		"--memory", fmt.Sprintf("size=%dM", l.RAMMB),
	}
	switch {
	case l.Kernel != "":
		args = append(args, "--kernel", l.Kernel, "--cmdline", l.Cmdline)
	case l.Firmware != "":
		args = append(args, "--kernel", l.Firmware)
	default:
		return nil, fmt.Errorf("cloud-hypervisor needs a firmware or a kernel (params microvm.firmware / microvm.kernel)")
	}
	// The image type is required: autodetection of raw disks is unsafe.
	args = append(args, "--disk", "path="+l.Disk+",image_type=raw")
	if l.Seed != "" {
		args = append(args, "path="+l.Seed+",readonly=on,image_type=raw")
	}
	args = append(args, "--net", fmt.Sprintf("tap=%s,mac=%s", l.Tap, l.MAC))
	if l.Console != "" {
		args = append(args, "--serial", "file="+l.Console, "--console", "off")
	}
	return args, nil
}

func (cloudHypervisor) pause(ctx context.Context, sock string) error {
	return apiCall(ctx, sock, http.MethodPut, "/api/v1/vm.pause", nil)
}

func (cloudHypervisor) resume(ctx context.Context, sock string) error {
	return apiCall(ctx, sock, http.MethodPut, "/api/v1/vm.resume", nil)
}

func (cloudHypervisor) powerOff(ctx context.Context, sock string) error {
	return apiCall(ctx, sock, http.MethodPut, "/api/v1/vm.power-button", nil)
}

func (cloudHypervisor) ping(ctx context.Context, sock string) error {
	return apiCall(ctx, sock, http.MethodGet, "/api/v1/vmm.ping", nil)
}
