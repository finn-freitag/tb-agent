package dockerqemu

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/finn-freitag/tb-agent/internal/cloudinit"
	"github.com/finn-freitag/tb-agent/internal/fsutil"
	"github.com/finn-freitag/tb-agent/internal/qimg"
)

// SeedBuilder writes a NoCloud seed ISO to path (overridable in tests).
type SeedBuilder func(ctx context.Context, path string, seed cloudinit.Seed) error

func writeSeedISO(_ context.Context, path string, seed cloudinit.Seed) error {
	b, err := seed.ISO()
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o640)
}

func have(bin string) bool { _, err := exec.LookPath(bin); return err == nil }

// resizeDisk grows a disk image to sizeGB with qemu-img when available
// (best effort: without qemu-img the image keeps its original size and the
// guest's cloud-init growpart has nothing to grow).
func resizeDisk(ctx context.Context, path string, sizeGB int64) {
	if sizeGB <= 0 || !have("qemu-img") {
		return
	}
	_ = qimg.Resize(ctx, bootFormat(path), path, sizeGB)
}

// bootFormat is the image format of a boot disk, by its extension (which
// is how the container picks it as well): only ".qcow2" is qcow2, anything
// else is raw. Never probe a guest-writable disk for its format: the guest
// could write a qcow2 header into a raw disk.
func bootFormat(path string) string {
	if strings.HasSuffix(path, ".qcow2") {
		return "qcow2"
	}
	return "raw"
}

// checkBootDisk refuses a qcow2 boot disk from outside (artifact, download)
// that refers to other files.
func checkBootDisk(ctx context.Context, path string) error {
	if path == "" || bootFormat(path) != "qcow2" {
		return nil
	}
	if _, err := qimg.Check(ctx, path, "qcow2"); err != nil {
		return fmt.Errorf("docker-qemu: boot disk %s: %w", filepath.Base(path), err)
	}
	return nil
}

// dirUsage returns the allocated bytes of all files below dir (sparse aware).
func dirUsage(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, de os.DirEntry, err error) error {
		if err != nil || de.IsDir() {
			return nil
		}
		info, err := de.Info()
		if err != nil {
			return nil
		}
		total += fsutil.Allocated(info)
		return nil
	})
	return total
}
