//go:build integration

package sysprep

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TB_IT_SYSPREP_IMAGE=/path/debian.qcow2 go test -tags integration ./internal/driver/sysprep
func TestGeneralizeReal(t *testing.T) {
	src := os.Getenv("TB_IT_SYSPREP_IMAGE")
	if src == "" {
		t.Skip("TB_IT_SYSPREP_IMAGE not set")
	}
	img := filepath.Join(t.TempDir(), "img.qcow2")
	if out, err := exec.Command("cp", "--sparse=always", src, img).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	ok, note := Generalize(context.Background(), img, "qcow2", "linux", "debian")
	if !ok {
		t.Fatal(note)
	}
	t.Log(note)
}
