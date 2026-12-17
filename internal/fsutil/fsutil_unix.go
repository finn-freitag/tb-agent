//go:build !windows

package fsutil

import (
	"io/fs"
	"os"
	"syscall"
)

// Allocated returns the bytes a file occupies on disk (sparse aware).
func Allocated(info fs.FileInfo) int64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return int64(st.Blocks) * 512
	}
	return info.Size()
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
