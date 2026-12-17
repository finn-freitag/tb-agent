//go:build linux

package microvm

import (
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

// Backend names (DriverCapabilities.backends, ArtifactInfo.backend).
const (
	Firecracker     = "firecracker"
	CloudHypervisor = "cloud-hypervisor"
)

// Config is the driver's section in the node config.
//
//	drivers:
//	  microvm:
//	    backend: firecracker                 # default backend: firecracker | cloud-hypervisor
//	    firecracker: firecracker             # binary names or absolute paths
//	    cloud_hypervisor: cloud-hypervisor
//	    kernel: /var/lib/tb-agent/microvm/vmlinux     # default uncompressed kernel (direct boot)
//	    firmware: /usr/share/cloud-hypervisor/CLOUDHV.fd   # default firmware of cloud-hypervisor (UEFI or hypervisor-fw)
//	    subnet: 10.77.0.0/16                 # carved into one /30 per device
//	    dns: [1.1.1.1, 9.9.9.9]              # resolvers handed to guests
//	    cgroup_root: /sys/fs/cgroup/tossbox-microvm
//	    stop_timeout: 30s
type Config struct {
	Backend         string        `yaml:"backend"`
	Firecracker     string        `yaml:"firecracker"`
	CloudHypervisor string        `yaml:"cloud_hypervisor"`
	Kernel          string        `yaml:"kernel"`
	Firmware        string        `yaml:"firmware"`
	Subnet          string        `yaml:"subnet"`
	DNS             []string      `yaml:"dns"`
	StorageDir      string        `yaml:"storage_dir"`
	CgroupRoot      string        `yaml:"cgroup_root"`
	StopTimeout     time.Duration `yaml:"stop_timeout"`
	KVMDevice       string        `yaml:"kvm_device"`
	// DockerUser makes the node's Docker firewall (FORWARD policy DROP)
	// let device traffic through by inserting rules into its DOCKER-USER
	// chain (default true; ignored when Docker's chain doesn't exist).
	DockerUser *bool `yaml:"docker_user_chain"`
}

func (c *Config) defaults(env driver.Env) error {
	if c.Firecracker == "" {
		c.Firecracker = "firecracker"
	}
	if c.CloudHypervisor == "" {
		c.CloudHypervisor = "cloud-hypervisor"
	}
	if c.Subnet == "" {
		c.Subnet = "10.77.0.0/16"
	}
	if len(c.DNS) == 0 {
		c.DNS = []string{"1.1.1.1", "9.9.9.9"}
	}
	if c.StorageDir == "" {
		c.StorageDir = filepath.Join(env.DataDir, "devices")
	}
	if c.CgroupRoot == "" {
		c.CgroupRoot = "/sys/fs/cgroup/tossbox-microvm"
	}
	if c.StopTimeout == 0 {
		c.StopTimeout = 30 * time.Second
	}
	if c.KVMDevice == "" {
		c.KVMDevice = "/dev/kvm"
	}
	switch c.Backend {
	case "", Firecracker, CloudHypervisor:
	default:
		return fmt.Errorf("microvm: backend must be %s or %s, got %q", Firecracker, CloudHypervisor, c.Backend)
	}
	p, err := netip.ParsePrefix(c.Subnet)
	if err != nil || !p.Addr().Is4() || p.Bits() > 24 || p.Bits() < 8 {
		return fmt.Errorf("microvm: subnet must be an IPv4 prefix between /8 and /24, got %q", c.Subnet)
	}
	for _, d := range c.DNS {
		if _, err := netip.ParseAddr(d); err != nil {
			return fmt.Errorf("microvm: dns: %w", err)
		}
	}
	return nil
}

func (c *Config) binary(backend string) string {
	if backend == CloudHypervisor {
		return c.CloudHypervisor
	}
	return c.Firecracker
}

func (c *Config) dockerUser() bool { return c.DockerUser == nil || *c.DockerUser }

// lookPath finds a binary in PATH and the sbin directories (the agent's
// PATH often lacks them although ip/nft/mke2fs live there).
func lookPath(name string) (string, error) {
	if filepath.IsAbs(name) {
		if _, err := exec.LookPath(name); err != nil {
			return "", err
		}
		return name, nil
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	for _, dir := range []string{"/usr/local/sbin", "/usr/sbin", "/sbin", "/usr/local/bin"} {
		if p, err := exec.LookPath(filepath.Join(dir, name)); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s not found in PATH", name)
}
