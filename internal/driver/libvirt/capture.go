package libvirt

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

var _ driver.ImageCapturer = (*Driver)(nil)

// ImageCaptureSupported implements driver.ImageCapturer.
func (d *Driver) ImageCaptureSupported() bool { return true }

// CaptureImage implements driver.ImageCapturer: the device's disk (or a
// backup's) is copied, flattened onto its base image into a standalone
// qcow2 and, if asked, generalized offline with virt-sysprep (libguestfs)
// when it is installed on the node.
func (d *Driver) CaptureImage(ctx context.Context, spec *agentv1.DeviceSpec, c driver.ImageCapture, progress func(string)) (*driver.CapturedImage, error) {
	lv, err := d.conn()
	if err != nil {
		return nil, err
	}
	src := c.Backup
	if src == nil {
		// Copy the current disk + firmware metadata (pausing a running VM
		// only while its overlay is copied).
		tmp := filepath.Join(c.Staging, "copy")
		if err := os.MkdirAll(tmp, 0o700); err != nil {
			return nil, err
		}
		defer os.RemoveAll(tmp)
		if _, err := d.copyState(ctx, lv, spec.DeviceId, tmp, progress); err != nil {
			return nil, err
		}
		src = &driver.Backup{ID: c.ID, Dir: tmp}
	}
	meta, err := readMeta(src.Dir)
	if err != nil {
		return nil, err
	}
	img := filepath.Join(c.Staging, "image.qcow2")
	if meta.BasePath != "" {
		if err := d.flatten(ctx, lv, spec.DeviceId, filepath.Join(src.Dir, backupDisk), meta, img, progress); err != nil {
			return nil, err
		}
	} else if err := linkOrCopy(filepath.Join(src.Dir, backupDisk), img); err != nil {
		return nil, err
	}
	out := &driver.CapturedImage{Path: img, Format: "qcow2", MinStorageGB: meta.minStorageGB(), Params: meta.params()}
	if meta.Version == 0 {
		out.Params = nil
	}
	notes := []string{}
	if meta.NVRAM || meta.TPMState {
		notes = append(notes, "UEFI variables and TPM state are not part of images")
	}
	if c.Generalize {
		progress("Generalizing")
		gen, note := generalize(ctx, img, spec)
		out.Generalized = gen
		notes = append(notes, note)
	}
	out.Notes = strings.Join(notes, "; ")
	return out, ctx.Err()
}

// generalize resets the identity of a disk image offline (best effort).
func generalize(ctx context.Context, img string, spec *agentv1.DeviceSpec) (bool, string) {
	if spec.GetTemplate().GetFamily() == "windows" {
		return false, "Windows can't be generalized offline: run sysprep /generalize /oobe /shutdown in the guest before capturing; the image was not generalized"
	}
	bin, err := exec.LookPath("virt-sysprep")
	if err != nil {
		return false, "virt-sysprep (libguestfs) is not installed on the node: the image was not generalized"
	}
	args := sysprepArgs(img, spec.GetTemplate().GetDefaultUser())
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

// sysprepArgs: virt-sysprep's default operations (machine-id, SSH host
// keys, logs, shell histories, DHCP leases, ...) plus cloud-init state, so
// cloud-init runs again on devices created from the image, and a locked
// password for the provisioning user.
func sysprepArgs(img, user string) []string {
	args := []string{"-a", img, "--format", "qcow2", "--operations", "defaults,-lvm-uuids",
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
