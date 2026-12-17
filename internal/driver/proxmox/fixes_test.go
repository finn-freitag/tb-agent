package proxmox

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// pveproxy answers chunked request bodies with 501: uploads must carry an
// exact Content-Length (the fake rejects chunked like the real thing).
func TestUploadHasContentLength(t *testing.T) {
	h := setup(t, nil)
	payload := bytes.Repeat([]byte("0123456789abcdef"), 5000)
	upid, err := h.d.api.uploadFile(context.Background(), "pve1", "local", "iso", "x.iso", int64(len(payload)), bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	if upid == "" {
		t.Error("no task")
	}
	if got := h.f.uploads["local:iso/x.iso"]; !bytes.Equal(got, payload) {
		t.Errorf("uploaded %d bytes, want %d (or content differs)", len(got), len(payload))
	}
	// An empty file is still a valid multipart body.
	if _, err := h.d.api.uploadFile(context.Background(), "pve1", "local", "iso", "e.iso", 0, strings.NewReader("")); err != nil {
		t.Fatal(err)
	}
}

func TestFakeRejectsChunkedUpload(t *testing.T) {
	h := setup(t, nil)
	req, _ := http.NewRequest(http.MethodPost, h.d.api.base+"/nodes/pve1/storage/local/upload", strings.NewReader("x"))
	req.ContentLength = -1 // chunked
	req.Header.Set("Content-Type", "multipart/form-data; boundary=b")
	err := h.d.api.send(h.d.api.upload, req, http.MethodPost, "/x", nil)
	if err == nil || !strings.Contains(err.Error(), "501") {
		t.Fatalf("chunked upload not rejected with 501: %v", err)
	}
}

// The seed ISO holds the password: a failed create must not leave it behind.
func TestSeedISODeletedWhenCreateFails(t *testing.T) {
	h := setup(t, nil)
	h.f.failTasks["qmcreate"] = "create failed"
	if err := h.d.Ensure(context.Background(), linuxSpec("seedfail"), nop); err == nil {
		t.Fatal("create should fail")
	}
	if _, ok := h.f.volumes["local"]["local:iso/tb-seedfail-cidata.iso"]; ok {
		t.Error("seed ISO with the password was left on the storage")
	}
}

func TestInternetPolicyBlocksIPv6(t *testing.T) {
	dests := func(mod func(*Config)) []string {
		h := setup(t, mod)
		if err := h.d.Ensure(context.Background(), linuxSpec("v6"), nop); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range h.vm(t).fwRules {
			if r.Get("action") == "DROP" {
				out = append(out, r.Get("dest"))
			}
		}
		return out
	}
	def := dests(nil)
	for _, want := range []string{"fe80::/10", "fc00::/7", "::/0"} {
		if !slices.Contains(def, want) {
			t.Errorf("default policy does not drop %s: %v", want, def)
		}
	}
	allow := dests(func(c *Config) { c.AllowIPv6 = true; c.DenyNets = []string{"2001:db8:1::/48"} })
	if slices.Contains(allow, "::/0") || !slices.Contains(allow, "fe80::/10") || !slices.Contains(allow, "2001:db8:1::/48") {
		t.Errorf("allow_ipv6: %v", allow)
	}
}
