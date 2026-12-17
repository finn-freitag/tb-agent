package lxc

import (
	"archive/tar"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

func TestBackupArtifactsAndResize(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "incus.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip(err)
	}
	fi := &fakeIncus{instances: map[string]*instance{}}
	inner := fi.handler(t)
	var imported []byte
	var put map[string]any
	var copied map[string]any
	var failPut atomic.Bool
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodPost && p == "/1.0/instances" && r.Header.Get("Content-Type") == "application/octet-stream":
			imported, _ = io.ReadAll(r.Body)
			n := r.Header.Get("X-Incus-name")
			fi.mu.Lock()
			fi.instances[n] = &instance{Name: n, Status: "Stopped", Config: map[string]string{
				"user.tossbox.device": "src", "volatile.eth0.hwaddr": "00:16:3e:00:00:01", "volatile.cloud-init.instance-id": "iid-1",
				"cloud-init.user-data": "#cloud-config old"}}
			fi.mu.Unlock()
			fi.async(w)
		case r.Method == http.MethodPost && p == "/1.0/instances":
			var b map[string]any
			json.NewDecoder(r.Body).Decode(&b)
			copied = b
			fi.mu.Lock()
			fi.instances[b["name"].(string)] = &instance{Name: b["name"].(string), Status: "Stopped", Config: map[string]string{}}
			fi.mu.Unlock()
			fi.async(w)
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/backups"):
			fi.async(w)
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/backups/tb-export/export"):
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write([]byte("incus-backup-tarball"))
		case r.Method == http.MethodDelete && strings.Contains(p, "/backups/"):
			fi.async(w)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/1.0/instances/") && !strings.Contains(p[len("/1.0/instances/"):], "/"):
			var b struct{ Name string }
			json.NewDecoder(r.Body).Decode(&b)
			fi.mu.Lock()
			old := strings.TrimPrefix(p, "/1.0/instances/")
			in := fi.instances[old]
			delete(fi.instances, old)
			in.Name = b.Name
			fi.instances[b.Name] = in
			fi.mu.Unlock()
			fi.async(w)
		case r.Method == http.MethodPut && failPut.Load() && strings.HasPrefix(p, "/1.0/instances/") && !strings.HasSuffix(p, "/state"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			w.Write([]byte(`{"type":"error","error":"Invalid config: bad volatile key","error_code":400}`))
		case r.Method == http.MethodPut && strings.HasPrefix(p, "/1.0/instances/") && !strings.HasSuffix(p, "/state"):
			json.NewDecoder(r.Body).Decode(&put)
			fi.mu.Lock()
			in := fi.instances[strings.TrimPrefix(p, "/1.0/instances/")]
			in.Config = map[string]string{}
			for k, v := range put["config"].(map[string]any) {
				in.Config[k] = v.(string)
			}
			in.Devices = map[string]map[string]string{}
			for n, dev := range put["devices"].(map[string]any) {
				in.Devices[n] = map[string]string{}
				for k, v := range dev.(map[string]any) {
					in.Devices[n][k] = v.(string)
				}
			}
			fi.mu.Unlock()
			fi.async(w)
		default:
			inner.ServeHTTP(w, r)
		}
	})
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h}}
	srv.Start()
	defer srv.Close()
	d := New(driver.Env{}, Config{Socket: sock})
	ctx := context.Background()
	progress := func(string) {}

	s := spec()
	if err := d.Ensure(ctx, s, func(agentv1.DeviceState, string) {}); err != nil {
		t.Fatal(err)
	}
	staging := t.TempDir()
	exp, err := d.ExportBackup(ctx, s, driver.Backup{ID: "b1"}, staging, progress)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(exp.Dir, exportFile)); string(b) != "incus-backup-tarball" {
		t.Fatalf("export %q", b)
	}
	if src := copied["source"].(map[string]any); src["source"] != "tb-d1/tb-backup-b1" || src["type"] != "copy" {
		t.Fatalf("copy %v", copied)
	}
	if _, ok := fi.instances["tb-d1-xfer"]; ok {
		t.Fatal("temporary instance left behind")
	}

	// The artifact's tarball is attacker-controlled: it asks for a
	// privileged instance with raw.lxc and a host disk device.
	evil := makeTar(t, []entry{
		{hdr: tar.Header{Name: "backup/index.yaml"}, data: strings.ReplaceAll(evilIndex, "virtual-machine", "container")},
		{hdr: tar.Header{Name: "backup/container/rootfs/etc/hostname"}, data: "guest"},
	})
	if err := os.WriteFile(filepath.Join(exp.Dir, exportFile), evil, 0o600); err != nil {
		t.Fatal(err)
	}

	// Import into a new device.
	n := spec()
	n.DeviceId, n.NetworkPolicy = "d2", "offline"
	if err := d.ImportBackup(ctx, n, exp.Dir, &agentv1.ArtifactInfo{}, progress); err != nil {
		t.Fatal(err)
	}
	if got := readTar(t, imported); strings.Contains(got["backup/index.yaml"], "raw.lxc") || strings.Contains(got["backup/index.yaml"], "privileged") ||
		!strings.Contains(got["backup/index.yaml"], "image.os") || got["backup/container/rootfs/etc/hostname"] != "guest" {
		t.Fatalf("tarball not imported sanitized: %q", got)
	}
	if fi.instances["tb-d2-old"] != nil || fi.instances["tb-d2-xfer"] != nil {
		t.Fatal("temporary instances left behind")
	}
	in := fi.instances["tb-d2"]
	if in == nil || in.Config[keyDevice] != "d2" || in.Config["volatile.eth0.hwaddr"] != "" || in.Config["volatile.cloud-init.instance-id"] != "iid-1" ||
		in.Config["limits.memory"] != "2048MiB" || in.Config[keyOffline] != "done" || in.Config["cloud-init.user-data"] != "#cloud-config old" {
		t.Fatalf("imported instance %+v", in)
	}
	if in.Devices["eth0"]["network"] != "tb-incus-off" || in.Devices["root"]["size"] != "10GiB" {
		t.Fatalf("devices %v", in.Devices)
	}
	r, err := d.AppliedResources(ctx, "d2")
	if err != nil || r.GetVcpus() != 2 || r.GetRamMb() != 2048 || r.GetStorageGb() != 10 || r.GetCpuCapPercent() != 25 {
		t.Fatalf("applied %v %v", r, err)
	}
	// Importing over an existing device: if the new instance can't be
	// configured it is deleted and the old one is back.
	fi.mu.Lock()
	fi.instances["tb-d2"].Config["user.marker"] = "old-instance"
	fi.mu.Unlock()
	failPut.Store(true)
	err = d.ImportBackup(ctx, n, exp.Dir, &agentv1.ArtifactInfo{}, progress)
	failPut.Store(false)
	if err == nil {
		t.Fatal("import with a failing configuration succeeded")
	}
	fi.mu.Lock()
	cur, aside, xfer := fi.instances["tb-d2"], fi.instances["tb-d2-old"], fi.instances["tb-d2-xfer"]
	fi.mu.Unlock()
	if cur == nil || cur.Config["user.marker"] != "old-instance" || aside != nil || xfer != nil {
		t.Fatalf("after failed import: current=%+v aside=%v xfer=%v", cur, aside, xfer)
	}
	// An import that fails before the swap leaves the old instance alone.
	if err := os.WriteFile(filepath.Join(exp.Dir, exportFile), []byte("not a tarball"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.ImportBackup(ctx, n, exp.Dir, &agentv1.ArtifactInfo{}, progress); err == nil {
		t.Fatal("garbage tarball imported")
	}
	if fi.instances["tb-d2"] == nil || fi.instances["tb-d2"].Config["user.marker"] != "old-instance" {
		t.Fatal("old instance lost")
	}
	// A leftover of an interrupted import (old instance still aside, nothing
	// under the real name) gets its name back.
	fi.mu.Lock()
	fi.instances["tb-d2-old"] = fi.instances["tb-d2"]
	delete(fi.instances, "tb-d2")
	fi.mu.Unlock()
	if err := d.recoverAside(ctx, "tb-d2", "tb-d2-old"); err != nil {
		t.Fatal(err)
	}
	if fi.instances["tb-d2"] == nil || fi.instances["tb-d2-old"] != nil {
		t.Fatal("interrupted import not recovered")
	}
	// Resize live: one PATCH with config + root device.
	n.Resources.RamMb, n.Resources.StorageGb = 4096, 20
	if err := d.Resize(ctx, n, driver.ResizeRequest{CPURAM: true, Disk: true, Live: true}); err != nil {
		t.Fatal(err)
	}
	if r, _ := d.AppliedResources(ctx, "d2"); r.GetRamMb() != 4096 || r.GetStorageGb() != 20 {
		t.Fatalf("after resize %v", r)
	}
}

func TestParseMiB(t *testing.T) {
	for in, want := range map[string]int64{"2048MiB": 2048, "10GiB": 10240, "1GB": 953, "": 0, "x": 0} {
		if got := parseMiB(in); got != want {
			t.Errorf("%q: %d want %d", in, got, want)
		}
	}
}
