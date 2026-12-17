//go:build !windows

package fsutil

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestCopyTreeSparseAndMeta(t *testing.T) {
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "a", "b"), 0o750); err != nil {
		t.Fatal(err)
	}
	// Sparse file: 64 MiB with 4 KiB of data in the middle.
	f, err := os.Create(filepath.Join(src, "a", "disk.img"))
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("x"), 4096)
	if _, err := f.WriteAt(payload, 32<<20); err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(64 << 20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := os.WriteFile(filepath.Join(src, "a", "b", "small"), []byte("hello"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("b/small", filepath.Join(src, "a", "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(src, "a", "b"), 0o511); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(src, "a", "b"), 0o755) })

	dst := filepath.Join(t.TempDir(), "copy")
	if err := CopyTree(src, dst, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dst, "a", "b"), 0o755) })
	got, err := os.ReadFile(filepath.Join(dst, "a", "disk.img"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 64<<20 || !bytes.Equal(got[32<<20:32<<20+4096], payload) || got[0] != 0 {
		t.Fatalf("disk.img content wrong (len %d)", len(got))
	}
	fi, _ := os.Stat(filepath.Join(dst, "a", "disk.img"))
	if blocks := fi.Sys().(*syscall.Stat_t).Blocks * 512; blocks > 8<<20 {
		t.Fatalf("copy is not sparse: %d bytes allocated", blocks)
	}
	if l, err := os.Readlink(filepath.Join(dst, "a", "link")); err != nil || l != "b/small" {
		t.Fatalf("symlink: %q %v", l, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "a", "link")); string(b) != "hello" {
		t.Fatalf("small: %q", b)
	}
	di, _ := os.Stat(filepath.Join(dst, "a", "b"))
	if di.Mode().Perm() != 0o511 {
		t.Fatalf("dir mode %v", di.Mode())
	}
	if CopyTree(src, dst, nil) == nil {
		t.Fatal("copy onto an existing dir must fail")
	}
}

func TestReplaceTree(t *testing.T) {
	base := t.TempDir()
	src, dir := filepath.Join(base, "src"), filepath.Join(base, "dir")
	_ = os.MkdirAll(src, 0o755)
	_ = os.MkdirAll(dir, 0o755)
	_ = os.WriteFile(filepath.Join(src, "f"), []byte("backup"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "f"), []byte("current"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "new"), []byte("x"), 0o644)
	if err := ReplaceTree(src, dir, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "f")); string(b) != "backup" {
		t.Fatalf("f = %q", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "new")); err == nil {
		t.Fatal("file created after the backup survived the restore")
	}
	if _, err := os.Stat(dir + ".old"); err == nil {
		t.Fatal("old dir left behind")
	}
}
