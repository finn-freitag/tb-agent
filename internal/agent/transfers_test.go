package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRestoreStemIsPerDevice(t *testing.T) {
	if restoreStem("d1", "art-1") == restoreStem("d2", "art-1") {
		t.Fatal("two devices restoring the same artifact share their staging area")
	}
	if restoreStem("d1", "art-1") == restoreStem("d1", "art-2") {
		t.Fatal("two artifacts share staging")
	}
}

func TestCleanTransfersDropsStalePartials(t *testing.T) {
	m := &Manager{transferDir: t.TempDir(), devices: map[string]*device{}}
	root := m.transferRoot()
	fresh, stale := restoreStem("d1", "a1"), restoreStem("d2", "a2")
	for _, n := range []string{fresh + ".part", fresh + ".part.json", stale + ".part", stale + ".part.json"} {
		if err := os.WriteFile(filepath.Join(root, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, stale+".d"), 0o700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-stalePartial - time.Hour)
	for _, n := range []string{stale + ".part", stale + ".part.json"} {
		if err := os.Chtimes(filepath.Join(root, n), old, old); err != nil {
			t.Fatal(err)
		}
	}
	m.cleanTransfers()
	for n, want := range map[string]bool{fresh + ".part": true, fresh + ".part.json": true, stale + ".part": false, stale + ".part.json": false, stale + ".d": false} {
		if _, err := os.Stat(filepath.Join(root, n)); (err == nil) != want {
			t.Errorf("%s: exists=%v, want %v", n, err == nil, want)
		}
	}
}
