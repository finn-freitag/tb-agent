package agent

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"google.golang.org/protobuf/proto"

	"github.com/finn-freitag/tb-agent/internal/driver"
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

func TestInvalidHostnameNeverReachesTheDriver(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	drv := newArtFake()
	m := NewManager(log, map[string]driver.Driver{"artfake": drv}, nopLicenses{}, newStore(t.TempDir()), NewForwarder("127.0.0.1", nil, log))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	spec := &agentv1.DeviceSpec{DeviceId: "h1", Driver: "artfake", Revision: 1, Hostname: "a'; rm -rf /; '", Power: agentv1.PowerState_POWER_STATE_RUNNING,
		Template:  &agentv1.TemplateSpec{Id: "debian", Family: "linux", Readiness: "none"},
		Resources: &agentv1.Resources{Vcpus: 1, RamMb: 512, StorageGb: 10}}
	m.Apply(spec)
	st := waitStatus(t, m, "h1", "failed", func(s *agentv1.DeviceStatus) bool {
		return s.State == agentv1.DeviceState_DEVICE_STATE_FAILED
	})
	if !strings.Contains(st.Message, "hostname") || drv.fromTpl != 0 {
		t.Fatalf("status %v, created %d", st, drv.fromTpl)
	}
	good := proto.Clone(spec).(*agentv1.DeviceSpec)
	good.Revision, good.Hostname = 2, "box-1"
	m.Apply(good)
	waitStatus(t, m, "h1", "running", func(s *agentv1.DeviceStatus) bool { return s.State == agentv1.DeviceState_DEVICE_STATE_RUNNING })
}
