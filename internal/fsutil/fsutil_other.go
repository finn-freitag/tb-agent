//go:build !linux

package fsutil

import (
	"io/fs"
	"os"
	"time"
)

func atime(info fs.FileInfo) time.Time { return info.ModTime() }

// copyData copies everything (no reflink / hole detection outside Linux).
func copyData(in, out *os.File, size int64) (int64, error) {
	return copyRange(in, out, 0, size)
}
