//go:build !windows

package artifact

import "golang.org/x/sys/unix"

// FreeBytes returns the bytes available to the agent below dir (-1 = unknown).
func FreeBytes(dir string) int64 {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return -1
	}
	return int64(st.Bavail) * int64(st.Bsize)
}
