// Package fsutil copies directory trees for device backups: sparse files
// stay sparse (or are reflinked on filesystems that support it), and
// ownership, permissions, symlinks and timestamps are preserved so container
// data (e.g. Android's /data) works after a restore.
package fsutil

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Usage returns the allocated bytes of all files below dir (sparse aware).
func Usage(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, de os.DirEntry, err error) error {
		if err != nil || de.IsDir() {
			return nil
		}
		info, err := de.Info()
		if err != nil {
			return nil
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			total += int64(st.Blocks) * 512
		} else {
			total += info.Size()
		}
		return nil
	})
	return total
}

// CopyTree copies the directory src to dst (which must not exist). Regular
// files, directories and symlinks are copied with their metadata; sockets,
// FIFOs and device nodes are skipped (programs recreate them). progress, if
// not nil, is called with the number of bytes copied so far.
func CopyTree(src, dst string, progress func(done int64)) error {
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("fsutil: %s already exists", dst)
	}
	var done int64
	type dirMeta struct {
		path string
		info fs.FileInfo
	}
	var dirs []dirMeta
	err := filepath.WalkDir(src, func(p string, de os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := os.Lstat(p)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil // vanished while copying (e.g. a temp file)
			}
			return err
		}
		switch mode := info.Mode(); {
		case mode.IsDir():
			if err := os.Mkdir(target, 0o700); err != nil {
				return err
			}
			dirs = append(dirs, dirMeta{target, info})
			return nil
		case mode&fs.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			if err := os.Symlink(link, target); err != nil {
				return err
			}
			chown(target, info, true)
			return nil
		case mode.IsRegular():
			n, err := CopyFile(p, target)
			if err != nil {
				return err
			}
			done += n
			if progress != nil {
				progress(done)
			}
			return applyMeta(target, info)
		default:
			return nil // socket, fifo, device
		}
	})
	if err != nil {
		return err
	}
	// Directory metadata last: copying into a directory changes its mtime
	// and a read-only mode would block the copy.
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := applyMeta(dirs[i].path, dirs[i].info); err != nil {
			return err
		}
	}
	return nil
}

func chown(p string, info fs.FileInfo, link bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	if link {
		_ = os.Lchown(p, int(st.Uid), int(st.Gid))
	} else {
		_ = os.Chown(p, int(st.Uid), int(st.Gid))
	}
}

func applyMeta(p string, info fs.FileInfo) error {
	chown(p, info, false) // best effort: fails when not running as root
	if err := os.Chmod(p, info.Mode()&(fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky)); err != nil {
		return err
	}
	atime := info.ModTime()
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		atime = time.Unix(st.Atim.Sec, st.Atim.Nsec)
	}
	return os.Chtimes(p, atime, info.ModTime())
}

// CopyFile copies one regular file to dst (created or truncated) and returns
// the number of bytes of data copied. It reflinks the file when the
// filesystem supports it (btrfs, xfs) and otherwise copies only the data
// regions, so sparse disk images stay sparse.
func CopyFile(src, dst string) (int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return 0, err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := copyData(in, out, fi.Size())
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(dst)
	}
	return n, err
}

func copyData(in, out *os.File, size int64) (int64, error) {
	if err := unix.IoctlFileClone(int(out.Fd()), int(in.Fd())); err == nil {
		return size, nil
	}
	var copied int64
	off := int64(0)
	for off < size {
		data, err := unix.Seek(int(in.Fd()), off, unix.SEEK_DATA)
		if err != nil {
			if errors.Is(err, unix.ENXIO) {
				break // only a hole left
			}
			if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
				// No SEEK_DATA support: copy everything.
				n, err := copyRange(in, out, off, size-off)
				return copied + n, err
			}
			return copied, err
		}
		hole, err := unix.Seek(int(in.Fd()), data, unix.SEEK_HOLE)
		if err != nil {
			return copied, err
		}
		n, err := copyRange(in, out, data, hole-data)
		copied += n
		if err != nil {
			return copied, err
		}
		off = hole
	}
	// Trailing hole: set the size without writing.
	return copied, out.Truncate(size)
}

func copyRange(in, out *os.File, off, n int64) (int64, error) {
	if _, err := in.Seek(off, io.SeekStart); err != nil {
		return 0, err
	}
	if _, err := out.Seek(off, io.SeekStart); err != nil {
		return 0, err
	}
	return io.Copy(out, io.LimitReader(in, n))
}

// ReplaceTree replaces the directory dir with a copy of src: the copy is
// made next to dir first, then swapped in, so a failed copy leaves dir as
// it was.
func ReplaceTree(src, dir string, progress func(done int64)) error {
	tmp := dir + ".restore"
	old := dir + ".old"
	_ = os.RemoveAll(tmp)
	_ = os.RemoveAll(old)
	if err := CopyTree(src, tmp, progress); err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}
	if err := os.Rename(dir, old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		_ = os.RemoveAll(tmp)
		return err
	}
	if err := os.Rename(tmp, dir); err != nil {
		_ = os.Rename(old, dir)
		return err
	}
	return os.RemoveAll(old)
}
