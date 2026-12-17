//go:build windows

package winsec

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// Runs on Windows only: after Protect the DACL of the directory and of
// files created below it consists of SYSTEM and Administrators alone.
func TestProtectDACL(t *testing.T) {
	dir := t.TempDir()
	if upToDate(dir) {
		t.Skip("temp dir already restricted")
	}
	if err := Protect(dir); err != nil {
		t.Fatal(err)
	}
	if !upToDate(dir) {
		t.Fatal("directory ACL not as wanted after Protect")
	}
	f := filepath.Join(dir, "secret")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(f, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	sids, _, err := sidsOf(sd)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sids {
		if s != "S-1-5-18" && s != "S-1-5-32-544" {
			t.Errorf("new file grants %s", s)
		}
	}
}
