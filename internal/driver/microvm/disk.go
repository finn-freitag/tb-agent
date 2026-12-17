//go:build linux

package microvm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/finn-freitag/tb-agent/internal/cloudinit"
	"github.com/finn-freitag/tb-agent/internal/fsutil"
	"github.com/finn-freitag/tb-agent/internal/qimg"
)

// isQcow2 reports whether the file starts with the qcow2 magic.
func isQcow2(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var m [4]byte
	_, err = f.Read(m[:])
	return err == nil && bytes.Equal(m[:], []byte("QFI\xfb"))
}

// copyDisk makes dst a raw disk with the content of src: qcow2 images are
// converted (a cached raw version of the base image is kept so later
// devices only need a sparse or reflink copy), raw images are copied sparse.
func (d *Driver) copyDisk(ctx context.Context, src, dst string, progress func(string)) error {
	if !isQcow2(src) {
		progress("Copying disk")
		_, err := fsutil.CopyFile(src, dst)
		return err
	}
	// The image comes from outside: refuse qcow2 files that name a backing
	// or data file (qemu-img would read that host path into the new disk).
	if _, err := qimg.Check(ctx, src, "qcow2"); err != nil {
		return fmt.Errorf("microvm: image %s: %w", filepath.Base(src), err)
	}
	fi, err := os.Stat(src)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%d", src, fi.Size(), fi.ModTime().UnixNano())))
	base := filepath.Join(d.baseDir(), hex.EncodeToString(sum[:8])+".raw")
	unlock := d.keyLock(base)
	defer unlock()
	if _, err := os.Stat(base); err != nil {
		progress("Converting image to raw")
		if err := os.MkdirAll(d.baseDir(), 0o750); err != nil {
			return err
		}
		tmp := base + ".part"
		if _, err := d.run(ctx, "", "qemu-img", "convert", "-f", "qcow2", "-O", "raw", src, tmp); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("microvm: converting the qcow2 image needs qemu-img: %w", err)
		}
		if err := os.Rename(tmp, base); err != nil {
			return err
		}
	}
	progress("Copying disk")
	_, err = fsutil.CopyFile(base, dst)
	return err
}

func (d *Driver) baseDir() string { return filepath.Join(filepath.Dir(d.cfg.StorageDir), "base") }

// growDisk extends a raw disk file to at least gb GiB (sparse). It returns
// an error if the file is larger already and shrinking was requested by a
// smaller gb: callers ignore that, disks never shrink.
func growDisk(path string, gb int64) error {
	if gb <= 0 {
		return nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if want := gb << 30; want > fi.Size() {
		return os.Truncate(path, want)
	}
	return nil
}

// seedParams builds the cloud-init seed for a new device.
func seedFiles(p cloudinit.Params, profile string, nc []byte) (cloudinit.Seed, error) {
	s, err := cloudinit.ForProfile(profile, p)
	if err != nil {
		return s, err
	}
	s.NetworkConfig = nc
	return s, nil
}

// netOnlySeed is the seed for a device restored into a different network
// slot: a new instance id makes cloud-init apply the network config again;
// users, keys and host keys stay what the restored guest has.
func netOnlySeed(id, hostname, instance string, nc []byte) cloudinit.Seed {
	meta := fmt.Sprintf("instance-id: %s\nlocal-hostname: %s\n", instance, hostname)
	user := "#cloud-config\nssh_deletekeys: false\npreserve_hostname: true\n"
	return cloudinit.Seed{MetaData: []byte(meta), UserData: []byte(user), NetworkConfig: nc}
}

// installSeed puts the cloud-init seed where the guest finds it: as an ISO
// attached to the VM (seedISO) or inside the guest's root filesystem at
// /var/lib/cloud/seed/nocloud (seedInject; no seed disk, no dependency on
// the guest kernel supporting iso9660/vfat, which stock microvm kernels
// don't).
func (d *Driver) installSeed(ctx context.Context, st *state, s cloudinit.Seed) error {
	dir := d.deviceDir(st.ID)
	switch st.Seed {
	case seedISO:
		iso, err := s.ISO()
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, seedName), iso, 0o600)
	case seedInject:
		return d.injectSeed(ctx, filepath.Join(dir, diskName), st.Root, s)
	}
	return fmt.Errorf("microvm: unknown seed format %q", st.Seed)
}

const seedDir = "/var/lib/cloud/seed/nocloud"

// injectSeed writes the NoCloud files into the ext4 root filesystem of a
// raw disk image with debugfs (no mounting, works without root).
//
// The root filesystem is the guest's (after a restore: a stranger's), and a
// bug in debugfs' ext4 parser must not be a host compromise: when the agent
// is root, debugfs runs as an unprivileged user and gets the disk, the
// command script and the seed files as inherited file descriptors.
func (d *Driver) injectSeed(ctx context.Context, disk, root string, s cloudinit.Seed) error {
	off, err := rootOffset(disk, root)
	if err != nil {
		return err
	}
	files := s.FileMap()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	// script builds the debugfs commands; src names the file holding the
	// content of a seed file.
	script := func(src func(name string) string) string {
		var cmds strings.Builder
		// Existing directories make mkdir fail harmlessly.
		cmds.WriteString("mkdir /var\nmkdir /var/lib\nmkdir /var/lib/cloud\nmkdir /var/lib/cloud/seed\nmkdir " + seedDir + "\n")
		for _, name := range names {
			fmt.Fprintf(&cmds, "rm %s/%s\nwrite %s %s/%s\n", seedDir, name, src(name), seedDir, name)
		}
		if !hasNetworkConfig(s) {
			fmt.Fprintf(&cmds, "rm %s/network-config\n", seedDir)
		}
		return cmds.String()
	}
	var write func() error
	var read func() (string, error)
	if os.Geteuid() == 0 {
		un, err := newUnprivDebugfs(ctx, disk, off, names, files)
		if err != nil {
			return err
		}
		defer un.close()
		write = func() error { return un.write(script(un.src)) }
		read = un.readMeta
	} else {
		tmp, err := os.MkdirTemp(filepath.Dir(disk), ".seed-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		for _, name := range names {
			if err := os.WriteFile(filepath.Join(tmp, name), files[name], 0o644); err != nil {
				return err
			}
		}
		sf := filepath.Join(tmp, "cmds")
		if err := os.WriteFile(sf, []byte(script(func(n string) string { return filepath.Join(tmp, n) })), 0o600); err != nil {
			return err
		}
		target := fmt.Sprintf("%s?offset=%d", disk, off)
		write = func() error {
			_, err := d.run(ctx, "", "debugfs", "-w", "-f", sf, target)
			return err
		}
		read = func() (string, error) {
			return d.run(ctx, "", "debugfs", "-R", "cat "+seedDir+"/meta-data", target)
		}
	}
	if err := write(); err != nil {
		return fmt.Errorf("microvm: writing the cloud-init seed needs debugfs (e2fsprogs) and an ext4 root filesystem: %w", err)
	}
	// debugfs reports failed commands on stderr but exits 0: read back.
	out, err := read()
	if err != nil || !strings.Contains(out, "instance-id") {
		return fmt.Errorf("microvm: cloud-init seed was not written into the root filesystem (is it ext4?): %s", strings.TrimSpace(out))
	}
	return nil
}

// unprivilegedUID is the user debugfs runs as when the agent is root
// ("nobody" on Debian and most distributions).
const unprivilegedUID = 65534

// unprivDebugfs runs debugfs on a disk as an unprivileged user. Nothing is
// passed by path (the device directory isn't accessible to that user):
// the disk is an inherited descriptor (its inode is owned by the user for
// the time of the call), script and seed files are anonymous memory files.
type unprivDebugfs struct {
	ctx    context.Context
	disk   *os.File
	off    int64
	names  []string // seed files, in the order of their descriptors
	files  []*os.File
	owner  [2]int
	closed bool
}

func newUnprivDebugfs(ctx context.Context, disk string, off int64, names []string, contents map[string][]byte) (*unprivDebugfs, error) {
	fi, err := os.Lstat(disk)
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("microvm: %s is not a regular file", disk)
	}
	f, err := os.OpenFile(disk, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	u := &unprivDebugfs{ctx: ctx, disk: f, off: off, names: names, owner: [2]int{int(st.Uid), int(st.Gid)}}
	if err := f.Chown(unprivilegedUID, unprivilegedUID); err != nil {
		f.Close()
		return nil, err
	}
	for _, n := range names {
		m, err := memFile(n, contents[n])
		if err != nil {
			u.close()
			return nil, err
		}
		u.files = append(u.files, m)
	}
	return u, nil
}

// memFile is an anonymous in-memory file with the given content.
func memFile(name string, content []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate("tb-"+name, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	if _, err := f.Write(content); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (u *unprivDebugfs) close() {
	if u.closed {
		return
	}
	u.closed = true
	_ = u.disk.Chown(u.owner[0], u.owner[1])
	u.disk.Close()
	for _, f := range u.files {
		f.Close()
	}
}

// fdPath is the path in the child of its n-th extra descriptor (the disk
// is 0, then the seed files, then the script).
func fdPath(n int) string { return fmt.Sprintf("/proc/self/fd/%d", 3+n) }

// src is the child's path of a seed file's content.
func (u *unprivDebugfs) src(name string) string {
	for i, n := range u.names {
		if n == name {
			return fdPath(1 + i)
		}
	}
	return ""
}

func (u *unprivDebugfs) run(extra []*os.File, args ...string) (string, error) {
	bin, err := lookPath("debugfs")
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(u.ctx, bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: unprivilegedUID, Gid: unprivilegedUID, Groups: []uint32{}}}
	cmd.ExtraFiles = append(append([]*os.File{u.disk}, u.files...), extra...)
	cmd.Dir = "/"
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("debugfs: %w: %s", err, strings.TrimSpace(out.String()))
	}
	return out.String(), nil
}

func (u *unprivDebugfs) write(script string) error {
	sf, err := memFile("cmds", []byte(script))
	if err != nil {
		return err
	}
	defer sf.Close()
	_, err = u.run([]*os.File{sf}, "-w", "-f", fdPath(1+len(u.files)), fmt.Sprintf("%s?offset=%d", fdPath(0), u.off))
	return err
}

func (u *unprivDebugfs) readMeta() (string, error) {
	return u.run(nil, "-R", "cat "+seedDir+"/meta-data", fmt.Sprintf("%s?offset=%d", fdPath(0), u.off))
}

func hasNetworkConfig(s cloudinit.Seed) bool { return len(s.NetworkConfig) > 0 }

// rootOffset returns the byte offset of the filesystem named by root (a
// device path like /dev/vda1: partition 1 of the GPT, or the whole disk).
func rootOffset(disk, root string) (int64, error) {
	i := len(root)
	for i > 0 && root[i-1] >= '0' && root[i-1] <= '9' {
		i--
	}
	n, _ := strconv.Atoi(root[i:])
	if n == 0 { // the whole disk holds the filesystem
		return 0, nil
	}
	return gptPartitionOffset(disk, n)
}

// gptPartitionOffset reads the GPT of a disk image and returns the start
// offset in bytes of partition number n (its slot in the entry array + 1).
func gptPartitionOffset(disk string, n int) (int64, error) {
	f, err := os.Open(disk)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	const sector = 512
	hdr := make([]byte, 92)
	if _, err := f.ReadAt(hdr, sector); err != nil || string(hdr[:8]) != "EFI PART" {
		return 0, fmt.Errorf("microvm: %s has no GPT partition table", filepath.Base(disk))
	}
	entriesLBA := int64(binary.LittleEndian.Uint64(hdr[72:]))
	count := int(binary.LittleEndian.Uint32(hdr[80:]))
	size := int(binary.LittleEndian.Uint32(hdr[84:]))
	if n < 1 || n > count || size < 128 || size > 1024 {
		return 0, fmt.Errorf("microvm: partition %d not found in the GPT", n)
	}
	e := make([]byte, size)
	if _, err := f.ReadAt(e, entriesLBA*sector+int64(n-1)*int64(size)); err != nil {
		return 0, err
	}
	if allZero(e[:16]) {
		return 0, fmt.Errorf("microvm: partition %d is empty", n)
	}
	return int64(binary.LittleEndian.Uint64(e[32:])) * sector, nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// specParams are the microvm.* params a device spec may set itself. The
// others select files on the node (kernel, firmware and their digests: a host
// path or an arbitrary URL for the agent to fetch) and come from the
// template only, which the operator controls.
var specParams = map[string]bool{
	"microvm.backend": true, "microvm.boot": true, "microvm.root": true,
	"microvm.cmdline": true, "microvm.seed": true,
}

// mergedParams overlays the device spec's params on the template's: spec
// params win, except for microvm.* keys outside specParams.
func mergedParams(tpl, spec map[string]string) map[string]string {
	out := make(map[string]string, len(tpl)+len(spec))
	for k, v := range tpl {
		out[k] = v
	}
	for k, v := range spec {
		if strings.HasPrefix(k, "microvm.") && !specParams[k] {
			continue
		}
		out[k] = v
	}
	return out
}

// cmdline is the guest kernel command line for direct kernel boot.
func cmdline(backend, root, extra string) string {
	args := []string{"console=ttyS0", "reboot=k", "panic=1", "root=" + root, "rootfstype=ext4", "rw", "random.trust_cpu=on",
		// Cloud images mount their EFI system partition (vfat), which stock
		// microvm kernels lack: a failing mount drops systemd into emergency mode.
		"fstab=no"}
	if backend == Firecracker {
		args = append(args, "pci=off") // virtio-mmio devices
	}
	if extra != "" {
		args = append(args, strings.Fields(extra)...)
	}
	return strings.Join(args, " ")
}
