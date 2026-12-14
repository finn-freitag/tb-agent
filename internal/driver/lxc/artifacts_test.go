package lxc

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

	// Import into a new device.
	n := spec()
	n.DeviceId, n.NetworkPolicy = "d2", "offline"
	if err := d.ImportBackup(ctx, n, exp.Dir, &agentv1.ArtifactInfo{}, progress); err != nil {
		t.Fatal(err)
	}
	if string(imported) != "incus-backup-tarball" {
		t.Fatal("tarball not imported")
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
