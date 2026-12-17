package libvirt

import "io/fs"

// fileOwner: no uid/gid on Windows (libvirt nodes are Linux hosts).
func fileOwner(fs.FileInfo) (uid, gid int, ok bool) { return 0, 0, false }
