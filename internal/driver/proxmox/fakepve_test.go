package proxmox

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakePVE is an in-memory imitation of the parts of the Proxmox VE API
// (/api2/json) the driver uses. Shapes follow the API viewer.
type fakePVE struct {
	t     *testing.T
	token string // expected Authorization header

	mu        sync.Mutex
	vms       map[int]*fakeVM
	volumes   map[string]map[string]int64 // storage -> volid -> size
	contents  map[string]string           // storage -> content list
	tasks     map[string]string           // upid -> exitstatus
	dcFW      bool
	nodes     []string
	reqs      []string // "METHOD path"
	forms     map[string][]url.Values
	uploads   map[string][]byte
	nextTask  int
	failTasks map[string]string // task type -> exit status
	ctime     int64
}

type fakeVM struct {
	node    string
	vmid    int
	config  map[string]string
	status  string
	fwOpts  url.Values
	fwRules []url.Values
	ip      string
	pw      map[string]string
}

func newFakePVE(t *testing.T) (*fakePVE, *httptest.Server) {
	f := &fakePVE{
		t: t, token: "PVEAPIToken=tossbox@pve!agent=s3cret",
		vms: map[int]*fakeVM{}, volumes: map[string]map[string]int64{"local": {}, "local-lvm": {}, "backup": {}},
		contents: map[string]string{"local": "iso,import,vztmpl,snippets", "local-lvm": "images,rootdir", "backup": "backup"},
		tasks:    map[string]string{}, dcFW: true, nodes: []string{"pve1", "pve2"},
		forms: map[string][]url.Values{}, uploads: map[string][]byte{}, failTasks: map[string]string{},
	}
	srv := httptest.NewTLSServer(f.handler())
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakePVE) count(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.reqs {
		if r == key {
			n++
		}
	}
	return n
}

func (f *fakePVE) lastForm(key string) url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	l := f.forms[key]
	if len(l) == 0 {
		return nil
	}
	return l[len(l)-1]
}

func reply(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
}

func fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"data": nil, "message": msg + "\n"})
}

// task registers a finished task and returns its UPID.
func (f *fakePVE) task(node, typ, id string) string {
	f.nextTask++
	upid := fmt.Sprintf("UPID:%s:%08X:00000000:00000000:%s:%s:tossbox@pve!agent:", node, f.nextTask, typ, id)
	exit := "OK"
	if e, ok := f.failTasks[typ]; ok {
		exit = e
	}
	f.tasks[upid] = exit
	return upid
}

func (f *fakePVE) handler() http.Handler {
	mux := http.NewServeMux()
	p := "/api2/json"
	vm := func(w http.ResponseWriter, r *http.Request) *fakeVM {
		id, _ := strconv.Atoi(r.PathValue("vmid"))
		v := f.vms[id]
		if v == nil || v.node != r.PathValue("node") {
			fail(w, 500, fmt.Sprintf("Configuration file 'nodes/%s/qemu-server/%d.conf' does not exist", r.PathValue("node"), id))
			return nil
		}
		return v
	}
	mux.HandleFunc("GET "+p+"/version", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]string{"version": "8.4.1", "release": "8.4"})
	})
	mux.HandleFunc("GET "+p+"/cluster/resources", func(w http.ResponseWriter, r *http.Request) {
		var out []map[string]any
		for _, n := range f.nodes {
			mem := int64(10 << 30)
			if n == "pve2" {
				mem = 2 << 30 // more free memory
			}
			out = append(out, map[string]any{"type": "node", "node": n, "status": "online", "maxcpu": 8, "maxmem": int64(32 << 30), "mem": mem})
		}
		for _, v := range f.vms {
			out = append(out, map[string]any{"type": "qemu", "node": v.node, "vmid": v.vmid, "name": v.config["name"], "tags": v.config["tags"], "status": v.status, "template": 0})
		}
		reply(w, out)
	})
	mux.HandleFunc("GET "+p+"/cluster/firewall/options", func(w http.ResponseWriter, r *http.Request) {
		en := 0
		if f.dcFW {
			en = 1
		}
		reply(w, map[string]any{"enable": en})
	})
	mux.HandleFunc("GET "+p+"/nodes/{node}/tasks/{upid}/status", func(w http.ResponseWriter, r *http.Request) {
		exit, ok := f.tasks[r.PathValue("upid")]
		if !ok {
			fail(w, 500, "no such task")
			return
		}
		reply(w, map[string]string{"status": "stopped", "exitstatus": exit})
	})
	mux.HandleFunc("GET "+p+"/nodes/{node}/storage/{storage}/status", func(w http.ResponseWriter, r *http.Request) {
		c, ok := f.contents[r.PathValue("storage")]
		if !ok {
			fail(w, 500, "storage does not exist")
			return
		}
		reply(w, map[string]any{"active": 1, "content": c, "total": int64(100 << 30), "avail": int64(50 << 30)})
	})
	mux.HandleFunc("GET "+p+"/nodes/{node}/storage/{storage}/content", func(w http.ResponseWriter, r *http.Request) {
		content, vmid := r.URL.Query().Get("content"), r.URL.Query().Get("vmid")
		var out []map[string]any
		for volid, size := range f.volumes[r.PathValue("storage")] {
			if content != "" && !strings.Contains(volid, ":"+content+"/") {
				continue
			}
			if vmid != "" && !strings.Contains(volid, "-qemu-"+vmid+"-") {
				continue
			}
			ct, _ := strconv.ParseInt(strings.TrimSuffix(volid[strings.LastIndex(volid, "-")+1:], ".vma.zst"), 10, 64)
			out = append(out, map[string]any{"volid": volid, "size": size, "ctime": ct})
		}
		reply(w, out)
	})
	mux.HandleFunc("DELETE "+p+"/nodes/{node}/storage/{storage}/content/{volume}", func(w http.ResponseWriter, r *http.Request) {
		vols := f.volumes[r.PathValue("storage")]
		vol := r.PathValue("volume")
		if _, ok := vols[vol]; !ok {
			fail(w, 500, "volume '"+vol+"' does not exist")
			return
		}
		delete(vols, vol)
		reply(w, f.task(r.PathValue("node"), "imgdel", vol))
	})
	mux.HandleFunc("POST "+p+"/nodes/{node}/storage/{storage}/download-url", func(w http.ResponseWriter, r *http.Request) {
		st := r.PathValue("storage")
		if !strings.Contains(f.contents[st], r.Form.Get("content")) {
			fail(w, 400, "content not allowed")
			return
		}
		if !strings.HasPrefix(r.Form.Get("url"), "https://") {
			fail(w, 400, "bad url")
			return
		}
		f.volumes[st][st+":"+r.Form.Get("content")+"/"+r.Form.Get("filename")] = 1 << 30
		reply(w, f.task(r.PathValue("node"), "download", st))
	})
	mux.HandleFunc("POST "+p+"/nodes/{node}/storage/{storage}/upload", func(w http.ResponseWriter, r *http.Request) {
		st := r.PathValue("storage")
		// like pveproxy: no chunked request bodies
		if r.ContentLength < 0 || len(r.TransferEncoding) > 0 {
			http.Error(w, "chunked transfer encoding not implemented", 501)
			return
		}
		file, hdr, err := r.FormFile("filename")
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		b, _ := io.ReadAll(file)
		content := r.FormValue("content")
		volid := st + ":" + content + "/" + hdr.Filename
		f.volumes[st][volid] = int64(len(b))
		f.uploads[volid] = b
		reply(w, f.task(r.PathValue("node"), "imgcopy", st))
	})
	mux.HandleFunc("POST "+p+"/nodes/{node}/qemu", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.Form.Get("vmid"))
		node := r.PathValue("node")
		if archive := r.Form.Get("archive"); archive != "" { // restore
			v := f.vms[id]
			if v == nil || r.Form.Get("force") != "1" {
				fail(w, 500, fmt.Sprintf("unable to restore VM %d - VM %d already exists", id, id))
				return
			}
			if v.status != "stopped" {
				fail(w, 500, "VM is running")
				return
			}
			v.config["restored-from"] = archive
			reply(w, f.task(node, "qmrestore", strconv.Itoa(id)))
			return
		}
		if _, ok := f.vms[id]; ok {
			fail(w, 500, fmt.Sprintf("unable to create VM %d - VM %d already exists on node '%s'", id, id, node))
			return
		}
		v := &fakeVM{node: node, vmid: id, config: map[string]string{}, status: "stopped", pw: map[string]string{}}
		for k := range r.Form {
			if k != "vmid" {
				v.config[k] = r.Form.Get(k)
			}
		}
		for _, k := range []string{"scsi0", "sata0", "virtio0"} {
			if d := v.config[k]; d != "" {
				src := ""
				for _, kv := range strings.Split(d, ",") {
					if s, ok := strings.CutPrefix(kv, "import-from="); ok {
						src = s
					}
				}
				st := src[:strings.Index(src, ":")]
				if _, ok := f.volumes[st][src]; !ok {
					fail(w, 500, "import source '"+src+"' does not exist")
					return
				}
				v.config[k] = fmt.Sprintf("local-lvm:vm-%d-disk-0,discard=on,size=3G", id)
			}
		}
		f.vms[id] = v
		reply(w, f.task(node, "qmcreate", strconv.Itoa(id)))
	})
	mux.HandleFunc("GET "+p+"/nodes/{node}/qemu/{vmid}/config", func(w http.ResponseWriter, r *http.Request) {
		if v := vm(w, r); v != nil {
			out := map[string]any{}
			for k, val := range v.config {
				if n, err := strconv.Atoi(val); err == nil && (k == "cores" || k == "memory" || k == "sockets") {
					out[k] = n
				} else {
					out[k] = val
				}
			}
			reply(w, out)
		}
	})
	mux.HandleFunc("PUT "+p+"/nodes/{node}/qemu/{vmid}/config", func(w http.ResponseWriter, r *http.Request) {
		if v := vm(w, r); v != nil {
			for k := range r.Form {
				if k == "delete" {
					for _, d := range strings.Split(r.Form.Get(k), ",") {
						delete(v.config, d)
					}
					continue
				}
				v.config[k] = r.Form.Get(k)
			}
			reply(w, nil)
		}
	})
	mux.HandleFunc("PUT "+p+"/nodes/{node}/qemu/{vmid}/resize", func(w http.ResponseWriter, r *http.Request) {
		if v := vm(w, r); v != nil {
			k := r.Form.Get("disk")
			if diskSizeGB(v.config[k]) > diskSizeGB("size="+r.Form.Get("size")) {
				fail(w, 500, "shrinking disks is not supported")
				return
			}
			parts := strings.Split(v.config[k], ",")
			for i, kv := range parts {
				if strings.HasPrefix(kv, "size=") {
					parts[i] = "size=" + r.Form.Get("size")
				}
			}
			v.config[k] = strings.Join(parts, ",")
			reply(w, f.task(v.node, "resize", strconv.Itoa(v.vmid)))
		}
	})
	mux.HandleFunc("GET "+p+"/nodes/{node}/qemu/{vmid}/status/current", func(w http.ResponseWriter, r *http.Request) {
		if v := vm(w, r); v != nil {
			mem := int64(0)
			if v.status == "running" {
				mem = 512 << 20
			}
			reply(w, map[string]any{"status": v.status, "qmpstatus": v.status, "mem": mem, "maxmem": int64(2 << 30), "cpu": 0.5, "cpus": 2})
		}
	})
	for _, action := range []string{"start", "stop", "shutdown", "resume"} {
		mux.HandleFunc("POST "+p+"/nodes/{node}/qemu/{vmid}/status/"+action, func(w http.ResponseWriter, r *http.Request) {
			if v := vm(w, r); v != nil {
				if action == "start" || action == "resume" {
					v.status = "running"
				} else {
					v.status = "stopped"
				}
				reply(w, f.task(v.node, "qm"+action, strconv.Itoa(v.vmid)))
			}
		})
	}
	mux.HandleFunc("DELETE "+p+"/nodes/{node}/qemu/{vmid}", func(w http.ResponseWriter, r *http.Request) {
		if v := vm(w, r); v != nil {
			if v.status != "stopped" {
				fail(w, 500, "VM is running - destroy failed")
				return
			}
			delete(f.vms, v.vmid)
			reply(w, f.task(v.node, "qmdestroy", strconv.Itoa(v.vmid)))
		}
	})
	mux.HandleFunc("PUT "+p+"/nodes/{node}/qemu/{vmid}/firewall/options", func(w http.ResponseWriter, r *http.Request) {
		if v := vm(w, r); v != nil {
			v.fwOpts = r.Form
			reply(w, nil)
		}
	})
	mux.HandleFunc("POST "+p+"/nodes/{node}/qemu/{vmid}/firewall/rules", func(w http.ResponseWriter, r *http.Request) {
		if v := vm(w, r); v != nil {
			v.fwRules = append(v.fwRules, r.Form)
			reply(w, nil)
		}
	})
	mux.HandleFunc("GET "+p+"/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces", func(w http.ResponseWriter, r *http.Request) {
		if v := vm(w, r); v != nil {
			if v.status != "running" || v.ip == "" {
				fail(w, 500, "QEMU guest agent is not running")
				return
			}
			reply(w, map[string]any{"result": []map[string]any{
				{"name": "lo", "ip-addresses": []map[string]any{{"ip-address-type": "ipv4", "ip-address": "127.0.0.1", "prefix": 8}}},
				{"name": "eth0", "ip-addresses": []map[string]any{
					{"ip-address-type": "ipv6", "ip-address": "fe80::1", "prefix": 64},
					{"ip-address-type": "ipv4", "ip-address": v.ip, "prefix": 24}}},
			}})
		}
	})
	mux.HandleFunc("POST "+p+"/nodes/{node}/qemu/{vmid}/agent/set-user-password", func(w http.ResponseWriter, r *http.Request) {
		if v := vm(w, r); v != nil {
			v.pw[r.Form.Get("username")] = r.Form.Get("password")
			reply(w, map[string]any{"result": map[string]any{}})
		}
	})
	mux.HandleFunc("POST "+p+"/nodes/{node}/vzdump", func(w http.ResponseWriter, r *http.Request) {
		id := r.Form.Get("vmid")
		f.ctime++
		vol := fmt.Sprintf("%s:backup/vzdump-qemu-%s-2026_12_14-10_00_00-%d.vma.zst", r.Form.Get("storage"), id, f.ctime)
		f.volumes[r.Form.Get("storage")][vol] = 123 << 20
		reply(w, f.task(r.PathValue("node"), "vzdump", id))
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != f.token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
			_ = r.ParseForm()
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		path := strings.TrimPrefix(r.URL.Path, "/api2/json")
		key := r.Method + " " + path
		f.reqs = append(f.reqs, key)
		if r.Method == http.MethodPost || r.Method == http.MethodPut {
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
				f.forms[key] = append(f.forms[key], r.PostForm)
			}
		}
		mux.ServeHTTP(w, r)
	})
}
