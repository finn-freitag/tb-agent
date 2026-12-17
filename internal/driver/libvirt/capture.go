package libvirt

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/driver/sysprep"
)

var _ driver.ImageCapturer = (*Driver)(nil)

// ImageCaptureSupported implements driver.ImageCapturer.
func (d *Driver) ImageCaptureSupported() bool { return true }

// CaptureImage implements driver.ImageCapturer: the device's disk (or a
// backup's) is copied, flattened onto its base image into a standalone
// qcow2 and, if asked, generalized offline with virt-sysprep (libguestfs)
// when it is installed on the node.
func (d *Driver) CaptureImage(ctx context.Context, spec *agentv1.DeviceSpec, c driver.ImageCapture, progress func(string)) (*driver.CapturedImage, error) {
	src := c.Backup
	if src == nil {
		lv, err := d.conn()
		if err != nil {
			return nil, err
		}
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
		lv, err := d.conn()
		if err != nil {
			return nil, err
		}
		if err := d.flatten(ctx, lv, spec.DeviceId, filepath.Join(src.Dir, backupDisk), meta, img, progress); err != nil {
			return nil, err
		}
	} else if err := checkDisk(ctx, filepath.Join(src.Dir, backupDisk), meta); err != nil {
		return nil, err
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
		gen, note := sysprep.Generalize(ctx, img, "qcow2", spec.GetTemplate().GetFamily(), spec.GetTemplate().GetDefaultUser())
		out.Generalized = gen
		notes = append(notes, note)
	}
	out.Notes = strings.Join(notes, "; ")
	return out, ctx.Err()
}
