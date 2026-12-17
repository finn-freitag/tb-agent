package fsutil

import "io/fs"

// Allocated returns the file size (allocation isn't reported by os.Stat on Windows).
func Allocated(info fs.FileInfo) int64 { return info.Size() }

// chown is a no-op on Windows: files belong to the agent's account.
func chown(string, fs.FileInfo, bool) {}
