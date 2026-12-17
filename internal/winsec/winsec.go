// Package winsec restricts Windows file system access to the agent's state:
// %ProgramData%\tb-agent inherits "Users: read" from %ProgramData%, which
// would expose the client key, device passwords (devices.json, seed ISOs),
// license keys and the node config to every local user. Protect replaces
// the ACL of a directory or file with a protected DACL that grants full
// control to SYSTEM and the Administrators group only. On other platforms
// the file modes (0600/0700) already do the job and Protect does nothing.
package winsec

// SDDL is the DACL set by Protect: protected (P, no inherited ACEs),
// auto-inherited (AI) to children, full access (FA) for Local System (SY)
// and Builtin Administrators (BA), inherited by sub-directories and files
// (OICI).
const SDDL = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// Protect applies SDDL to each existing path (directories also protect
// everything below them through inheritance). Missing paths are skipped.
// It is idempotent and cheap when the ACL is already as wanted.
func Protect(paths ...string) error {
	for _, p := range paths {
		if p == "" {
			continue
		}
		if err := protect(p); err != nil {
			return err
		}
	}
	return nil
}
