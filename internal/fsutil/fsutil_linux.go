package fsutil

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func atime(info fs.FileInfo) time.Time {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return time.Unix(st.Atim.Sec, st.Atim.Nsec)
	}
	return info.ModTime()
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
