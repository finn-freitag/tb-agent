//go:build windows

package winsec

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// sidsOf returns the trustee SIDs of the (allow) ACEs of the DACL and
// whether the DACL is protected against inheritance.
func sidsOf(sd *windows.SECURITY_DESCRIPTOR) (sids []string, protected bool, err error) {
	ctrl, _, err := sd.Control()
	if err != nil {
		return nil, false, err
	}
	protected = ctrl&windows.SE_DACL_PROTECTED != 0
	acl, _, err := sd.DACL()
	if err != nil {
		return nil, false, err
	}
	if acl == nil {
		return nil, protected, nil // NULL DACL: everyone
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return nil, false, err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			sids = append(sids, fmt.Sprintf("type-%d", ace.Header.AceType))
			continue
		}
		sids = append(sids, (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String())
	}
	return sids, protected, nil
}

// upToDate reports whether p already has exactly the wanted DACL.
func upToDate(p string) bool {
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	sids, protected, err := sidsOf(sd)
	if err != nil || !protected || len(sids) != 2 {
		return false
	}
	return (sids[0] == "S-1-5-18" && sids[1] == "S-1-5-32-544") || (sids[1] == "S-1-5-18" && sids[0] == "S-1-5-32-544")
}

func protect(p string) error {
	if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if upToDate(p) {
		return nil
	}
	sd, err := windows.SecurityDescriptorFromString(SDDL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	// PROTECTED_DACL_SECURITY_INFORMATION cuts the inheritance from
	// %ProgramData%; the new ACEs are propagated to existing children.
	err = windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	if err != nil {
		return fmt.Errorf("winsec: restrict access to %s: %w", p, err)
	}
	return nil
}
