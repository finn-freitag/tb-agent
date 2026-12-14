package artifact

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Reserve is kept free on the agent's filesystem by transfers (a variable
// so tests on small temporary filesystems can lower it).
var Reserve int64 = 2 << 30

// FreeBytes returns the bytes available to the agent below dir (-1 = unknown).
func FreeBytes(dir string) int64 {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return -1
	}
	return int64(st.Bavail) * int64(st.Bsize)
}

// CheckSpace fails if need bytes (plus Reserve) don't fit below dir.
func CheckSpace(dir string, need int64) error {
	free := FreeBytes(dir)
	if free < 0 {
		return nil
	}
	if need+Reserve > free {
		return fmt.Errorf("not enough free space on the node: need %d MB, %d MB available (keeping %d MB free)", need>>20, max(free-Reserve, 0)>>20, Reserve>>20)
	}
	return nil
}
