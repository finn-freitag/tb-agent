package libvirt

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCopyNoFollowRefusesSymlinks(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	write(t, secret, "host secret")
	link := filepath.Join(dir, "VARS.fd")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	if err := copyNoFollow(link, filepath.Join(dir, "out")); err == nil {
		t.Fatal("a symlink was followed when reading firmware state")
	}
	if _, err := os.Stat(filepath.Join(dir, "out")); err == nil {
		t.Fatal("output created")
	}
	real := filepath.Join(dir, "real")
	write(t, real, "nvram")
	if err := copyNoFollow(real, filepath.Join(dir, "out")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "out")); string(b) != "nvram" {
		t.Fatalf("%q", b)
	}
}

func TestReplaceFileDoesNotWriteThroughPlantedLink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	write(t, victim, "keep me")
	dst := filepath.Join(dir, "guest_VARS.fd")
	write(t, dst, "old")
	// The owner of the nvram directory plants the temp file name as a link.
	if err := os.Symlink(victim, dst+".tb-restore"); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "src")
	write(t, src, "new vars")
	if err := replaceFile(src, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep me" {
		t.Fatalf("the restore wrote through a symlink: %q", b)
	}
	if b, _ := os.ReadFile(dst); string(b) != "new vars" {
		t.Fatalf("dst %q", b)
	}
}

func TestCopyRegularTreeSkipsAndRefusesLinks(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "tpm2")
	write(t, src+"/tpm2-00.permall", "state")
	write(t, src+"/sub/x", "x")
	write(t, src+"/.lock", "lock")
	write(t, src+"/swtpm.lock", "lock")
	secret := filepath.Join(root, "secret")
	write(t, secret, "host secret")
	if err := os.Symlink(secret, src+"/evil"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, src+"/evildir"); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(root, "out", "tpm")
	if err := copyRegularTree(src, dst); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]bool{"tpm2-00.permall": true, "sub/x": true, "evil": false, "evildir": false, ".lock": false, "swtpm.lock": false} {
		if _, err := os.Lstat(filepath.Join(dst, p)); (err == nil) != want {
			t.Errorf("%s: exists=%v want %v", p, err == nil, want)
		}
	}
	// A symlink as source root or as the destination's parent is refused.
	linkSrc := filepath.Join(root, "linksrc")
	if err := os.Symlink(src, linkSrc); err != nil {
		t.Fatal(err)
	}
	if err := copyRegularTree(linkSrc, filepath.Join(root, "o2")); err == nil {
		t.Fatal("symlinked source accepted")
	}
	parent := filepath.Join(root, "uuid")
	target := t.TempDir()
	if err := os.Symlink(target, parent); err != nil {
		t.Fatal(err)
	}
	if err := copyRegularTree(src, filepath.Join(parent, "tpm2")); err == nil {
		t.Fatal("symlinked destination parent accepted")
	}
	if ents, _ := os.ReadDir(target); len(ents) != 0 {
		t.Fatalf("files written through the link: %v", ents)
	}
}
