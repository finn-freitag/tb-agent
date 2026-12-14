// Package sysprep generalizes captured Linux disk images offline with
// virt-sysprep (libguestfs), when it is installed on the node.
package sysprep

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Generalize resets the identity of a disk image offline (best effort).
// It returns whether the image was generalized and a note for the user.
func Generalize(ctx context.Context, img, format, family, user string) (bool, string) {
	if family == "windows" {
		return false, "Windows can't be generalized offline: run sysprep /generalize /oobe /shutdown in the guest before capturing; the image was not generalized"
	}
	bin, err := exec.LookPath("virt-sysprep")
	if err != nil {
		return false, "virt-sysprep (libguestfs) is not installed on the node: the image was not generalized"
	}
	args := Args(img, format, user)
	cmd := exec.CommandContext(ctx, bin, args...)
	// The direct backend runs the appliance with plain QEMU (no libvirt
	// session needed, works for root and in containers with /dev/kvm).
	cmd.Env = append(os.Environ(), "LIBGUESTFS_BACKEND=direct")
	if out, err := cmd.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 300 {
			msg = msg[len(msg)-300:]
		}
		return false, fmt.Sprintf("generalizing with virt-sysprep failed, the image was not generalized: %v: %s", err, msg)
	}
	return true, "generalized with virt-sysprep (machine-id, SSH host keys, cloud-init state, DHCP leases, logs, histories, user password)"
}

// Args: virt-sysprep's default operations (machine-id, SSH host
// keys, logs, shell histories, DHCP leases, ...) plus cloud-init state, so
// cloud-init runs again on devices created from the image, and a locked
// password for the provisioning user.
func Args(img, format, user string) []string {
	args := []string{"--format", format, "-a", img, "--operations", "defaults,-lvm-uuids",
		"--delete", "/var/lib/cloud/instance", "--delete", "/var/lib/cloud/instances/*", "--delete", "/var/lib/cloud/data/*",
		"--delete", "/var/log/cloud-init*.log"}
	if user != "" && user != "root" && validUser(user) {
		args = append(args, "--password", user+":disabled")
	}
	return args
}

func validUser(u string) bool {
	for _, r := range u {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return u != ""
}
