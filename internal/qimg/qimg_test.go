package qimg

import (
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// hdr builds a minimal qcow2 v3 header.
func hdr(backing string, dataFile bool) []byte {
	b := make([]byte, 4096)
	copy(b, qcowMagic)
	binary.BigEndian.PutUint32(b[4:], 3)
	binary.BigEndian.PutUint64(b[24:], 1<<30)
	binary.BigEndian.PutUint32(b[100:], 104)
	off := 104
	if dataFile {
		binary.BigEndian.PutUint64(b[72:], incompatDataFile)
		binary.BigEndian.PutUint32(b[off:], extDataFileName)
		binary.BigEndian.PutUint32(b[off+4:], 5)
		copy(b[off+8:], "/data")
		off += 16
	}
	if backing != "" {
		binary.BigEndian.PutUint64(b[8:], uint64(off+8))
		binary.BigEndian.PutUint32(b[16:], uint32(len(backing)))
		copy(b[off+8:], backing)
	}
	return b
}

func write(t *testing.T, b []byte) string {
	p := filepath.Join(t.TempDir(), "x.img")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseHeader(t *testing.T) {
	ctx := context.Background()
	if _, err := Check(ctx, write(t, hdr("", false)), "qcow2"); err != nil && Available() {
		// A bare header is no valid image for qemu-img; only the Go path counts.
		t.Logf("qemu-img rejected the synthetic header: %v", err)
	}
	i, err := Inspect(ctx, write(t, hdr("/etc/shadow", false)), "qcow2")
	if err != nil || i.Backing != "/etc/shadow" || i.Standalone() {
		t.Fatalf("backing not detected: %+v %v", i, err)
	}
	i, err = Inspect(ctx, write(t, hdr("", true)), "qcow2")
	if err != nil || !i.ExternalData || i.DataFile != "/data" {
		t.Fatalf("data file not detected: %+v %v", i, err)
	}
	if _, err := Check(ctx, write(t, hdr("/etc/shadow", false)), "qcow2"); err == nil {
		t.Fatal("backing file accepted")
	}
	if _, err := Check(ctx, write(t, hdr("", true)), "qcow2"); err == nil {
		t.Fatal("data file accepted")
	}
	if _, err := CheckOverlay(ctx, write(t, hdr("/pool/base.img", false)), "/pool/base.img"); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckOverlay(ctx, write(t, hdr("/etc/shadow", false)), "/pool/base.img"); err == nil {
		t.Fatal("foreign backing accepted for overlay")
	}
	if _, err := CheckOverlay(ctx, write(t, hdr("", false)), "/pool/base.img"); err == nil {
		t.Fatal("overlay without its backing file accepted")
	}
	// Garbage with the magic but a bad version.
	b := hdr("", false)
	b[7] = 9
	if _, err := Inspect(ctx, write(t, b), "qcow2"); err == nil {
		t.Fatal("bad version accepted")
	}
	if _, err := Inspect(ctx, write(t, []byte("hello")), "qcow2"); err == nil {
		t.Fatal("raw accepted as qcow2")
	}
}

func TestRawKeepsQcowHeaderAsData(t *testing.T) {
	i, err := Check(context.Background(), write(t, hdr("/etc/shadow", false)), "raw")
	if err != nil || i.Format != "raw" || i.VirtualSize != 4096 {
		t.Fatalf("%+v %v", i, err)
	}
	p, err := Probe(write(t, hdr("/etc/shadow", false)))
	if err != nil || p.Format != "qcow2" || p.Backing != "/etc/shadow" {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestRealQemuImg(t *testing.T) {
	if !Available() {
		t.Skip("qemu-img not installed")
	}
	ctx := context.Background()
	dir := t.TempDir()
	run := func(args ...string) {
		if out, err := exec.Command("qemu-img", args...).CombinedOutput(); err != nil {
			t.Fatalf("qemu-img %v: %v: %s", args, err, out)
		}
	}
	plain := filepath.Join(dir, "plain.qcow2")
	run("create", "-f", "qcow2", plain, "1M")
	if i, err := Check(ctx, plain, "qcow2"); err != nil || i.VirtualSize != 1<<20 {
		t.Fatalf("plain: %+v %v", i, err)
	}
	host := filepath.Join(dir, "hostfile")
	os.WriteFile(host, []byte("secret"), 0o600)
	bad := filepath.Join(dir, "bad.qcow2")
	run("create", "-f", "qcow2", "-b", host, "-F", "raw", bad)
	if _, err := Check(ctx, bad, "qcow2"); err == nil || !strings.Contains(err.Error(), "backing") {
		t.Fatalf("backing file accepted: %v", err)
	}
	ext := filepath.Join(dir, "ext.qcow2")
	run("create", "-f", "qcow2", "-o", "data_file="+filepath.Join(dir, "ext.data")+",data_file_raw=on", ext, "1M")
	if _, err := Check(ctx, ext, "qcow2"); err == nil {
		t.Fatal("external data file accepted")
	}
	// Convert raw -> qcow2 of a raw file that merely looks like qcow2.
	raw := filepath.Join(dir, "guest.raw")
	b := make([]byte, 1<<20)
	copy(b, hdr(host, false))
	os.WriteFile(raw, b, 0o600)
	out := filepath.Join(dir, "out.qcow2")
	if err := Convert(ctx, "raw", "qcow2", raw, out); err != nil {
		t.Fatal(err)
	}
	if i, err := Check(ctx, out, "qcow2"); err != nil || i.VirtualSize != 1<<20 {
		t.Fatalf("converted: %+v %v", i, err)
	}
	back := filepath.Join(dir, "back.raw")
	run("convert", "-f", "qcow2", "-O", "raw", out, back)
	got, _ := os.ReadFile(back)
	if string(got[:4]) != qcowMagic || strings.Contains(string(got), "secret") {
		t.Fatal("capture did not keep the guest bytes verbatim")
	}
}
