package libvirt

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Firmware state lives in directories owned by unprivileged users (swtpm's
// state dir, QEMU's nvram files). The agent reads and writes them as root, so
// a symlink planted there must never be followed: reads open with
// O_NOFOLLOW, writes create new files exclusively (O_EXCL, which also fails
// on a symlink), trees are walked with os.Root (no escape through symlinks).

// openNoFollow opens a regular file for reading, refusing symlinks.
func openNoFollow(p string) (*os.File, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", p)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// copyNoFollow copies the regular file src to a new file dst (an existing
// dst, also a symlink, is removed first; the new file is created exclusively).
func copyNoFollow(src, dst string) error {
	in, err := openNoFollow(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.Remove(dst); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(dst)
	}
	return err
}

// refuseSymlink fails if p is a symlink.
func refuseSymlink(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symbolic link", p)
	}
	return nil
}

// copyRegularTree copies the regular files and directories below src into
// dst (which must not be, or contain, symlinks). Everything else, and
// swtpm's lock file, is skipped.
func copyRegularTree(src, dst string) error {
	if err := refuseSymlink(src); err != nil {
		return err
	}
	sr, err := os.OpenRoot(src)
	if err != nil {
		return err
	}
	defer sr.Close()
	if err := refuseSymlink(filepath.Dir(dst)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	if err := refuseSymlink(dst); err != nil {
		return err
	}
	dr, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer dr.Close()
	return fs.WalkDir(sr.FS(), ".", func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		switch {
		case de.IsDir():
			if p == "." {
				return nil
			}
			if err := dr.Mkdir(p, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
		case de.Type().IsRegular():
			if strings.HasSuffix(de.Name(), ".lock") {
				return nil // swtpm's lock file
			}
			in, err := sr.Open(p)
			if err != nil {
				return err
			}
			defer in.Close()
			if fi, err := in.Stat(); err != nil || !fi.Mode().IsRegular() {
				return nil
			}
			out, err := dr.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}
			_, err = io.Copy(out, in)
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			return err
		}
		return nil
	})
}

// replaceFile copies src over dst atomically (same directory temp file),
// keeping dst's owner.
func replaceFile(src, dst string) error {
	tmp := dst + ".tb-restore"
	if err := copyNoFollow(src, tmp); err != nil {
		return err
	}
	if fi, err := os.Lstat(dst); err == nil {
		if uid, gid, ok := fileOwner(fi); ok {
			_ = os.Lchown(tmp, uid, gid)
		}
	}
	return os.Rename(tmp, dst)
}
