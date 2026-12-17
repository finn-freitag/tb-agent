//go:build !windows

package hostinfo

import "golang.org/x/sys/unix"

// StorageGB returns total and free GiB of the filesystem holding path.
func StorageGB(path string) (total, free int64) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, 0
	}
	bs := int64(st.Bsize)
	return int64(st.Blocks) * bs >> 30, int64(st.Bavail) * bs >> 30
}
