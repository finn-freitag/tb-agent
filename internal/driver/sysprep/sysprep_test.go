package sysprep

import (
	"context"
	"strings"
	"testing"
)

func TestArgs(t *testing.T) {
	a := strings.Join(Args("/i.qcow2", "qcow2", "tossbox"), " ")
	if !strings.Contains(a, "--password tossbox:disabled") || !strings.Contains(a, "/var/lib/cloud/instance") || !strings.Contains(a, "--format qcow2") {
		t.Fatal(a)
	}
	if strings.Contains(strings.Join(Args("/i", "raw", "bad;user"), " "), "--password") {
		t.Fatal("invalid user name passed to virt-sysprep")
	}
	if ok, note := Generalize(context.Background(), "/i", "qcow2", "windows", "x"); ok || !strings.Contains(note, "sysprep") {
		t.Fatal(ok, note)
	}
}
