package winsec

import (
	"os"
	"strings"
	"testing"
)

// The SDDL must grant exactly SYSTEM and Administrators, protected from
// inheritance and inheritable by children.
func TestSDDL(t *testing.T) {
	if !strings.HasPrefix(SDDL, "D:P") {
		t.Errorf("DACL must be protected: %s", SDDL)
	}
	aces := strings.Count(SDDL, "(")
	if aces != 2 || !strings.Contains(SDDL, ";;;SY)") || !strings.Contains(SDDL, ";;;BA)") {
		t.Errorf("want SY and BA only: %s", SDDL)
	}
	for _, bad := range []string{";;;WD)", ";;;BU)", ";;;AU)", ";;;IU)", ";;;AC)"} {
		if strings.Contains(SDDL, bad) {
			t.Errorf("SDDL grants %s", bad)
		}
	}
	if strings.Count(SDDL, "OICI") != 2 || strings.Count(SDDL, "A;OICI;FA") != 2 {
		t.Errorf("ACEs must be inheritable full-control allows: %s", SDDL)
	}
}

func TestProtectSkipsMissingAndEmpty(t *testing.T) {
	if err := Protect("", t.TempDir()+"/does-not-exist"); err != nil {
		t.Fatal(err)
	}
}

func TestProtectExisting(t *testing.T) {
	dir := t.TempDir()
	f := dir + "/x"
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Protect(dir, f); err != nil {
		t.Fatal(err)
	}
	if err := Protect(dir, f); err != nil { // idempotent
		t.Fatal(err)
	}
}
