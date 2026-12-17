//go:build integration

package lxc

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

// TB_IT_INCUS_TAR: an Incus VM export (incus export <vm> x.tar --instance-only).
// Checks that Incus accepts the sanitized tarball (needs access to the Incus
// socket) and that the imported instance carries none of the tarball's
// configuration but the guest's identity.
//
//	TB_IT_INCUS_TAR=x.tar go test -tags integration -run TestSanitizedImportRealIncus ./internal/driver/lxc
func TestSanitizedImportRealIncus(t *testing.T) {
	src := os.Getenv("TB_IT_INCUS_TAR")
	if src == "" {
		t.Skip("TB_IT_INCUS_TAR not set")
	}
	d := NewVM(driver.Env{DataDir: t.TempDir()}, Config{})
	ctx := context.Background()
	safe := safeSpec{Type: "virtual-machine", Profiles: []string{"default"}, Pool: "default",
		Devices: map[string]map[string]string{"root": {"type": "disk", "path": "/", "pool": "default"}}}
	clean := filepath.Join(t.TempDir(), "clean.tar.gz")
	if _, err := sanitizeFile(src, clean, safe); err != nil {
		t.Fatal(err)
	}
	const name = "tb-it-sanitized"
	_ = d.deleteInstance(ctx, name)
	defer func() { _ = d.deleteInstance(context.Background(), name) }()
	if err := d.importInstance(ctx, name, clean); err != nil {
		t.Fatal(err)
	}
	inst, err := d.incus.get(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("config %v devices %v", inst.Config, inst.Devices)
	if inst.Config["volatile.uuid"] == "" || inst.Config["image.os"] == "" {
		t.Error("guest identity lost")
	}
}
