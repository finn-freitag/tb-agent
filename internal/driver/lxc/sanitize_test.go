package lxc

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"gopkg.in/yaml.v3"
)

const evilIndex = `name: evil
backend: dir
pool: default
optimized: false
optimized_header: false
type: virtual-machine
snapshots: [s1]
config:
  container:
    architecture: x86_64
    name: evil
    type: virtual-machine
    ephemeral: false
    stateful: false
    profiles: [default, privileged]
    config:
      image.os: Debian
      raw.lxc: "lxc.hook.pre-start = /tmp/pwn"
      raw.qemu: "-drive file=/etc/shadow"
      raw.apparmor: "mount,"
      security.privileged: "true"
      security.devlxd: "true"
      boot.autostart: "true"
      linux.kernel_modules: "vfio"
      volatile.idmap.next: '[{"Isuid":true,"Isgid":false,"Hostid":0,"Nsid":0,"Maprange":65536}]'
      volatile.uuid: f3bb03cc-6929-4320-b904-e58294002511
      volatile.base_image: "../../etc"
      volatile.eth0.hwaddr: 10:66:6a:44:80:d8
      volatile.bad: "x"
      security.secureboot: "false"
      cloud-init.user-data: "#cloud-config\n"
      user.foo: bar
    devices:
      root: {path: /, pool: default, type: disk}
      host: {type: disk, source: /, path: /host}
      tb-seed: {type: disk, source: /etc/shadow}
      gpu: {type: gpu}
      usb: {type: usb, vendorid: "1234"}
    expanded_config: {raw.lxc: "evil"}
    expanded_devices: {host: {type: disk, source: /}}
    created_at: 2026-12-17T06:08:24.692911804Z
    description: pwn
    status: Stopped
    project: default
  pool:
    config: {source: /etc}
    name: default
    driver: dir
  profiles:
  - name: default
    config: {raw.lxc: evil}
    devices: {host: {type: disk, source: /}}
  volume:
    config: {size: 1TiB, zfs.mount_options: foo, block.mount_options: "suid", block.filesystem: ext4, volatile.uuid: f3bb03cc-6929-4320-b904-e58294002511}
    name: evil
    type: virtual-machine
    content_type: block
`

func testSafe() safeSpec {
	return safeSpec{Type: "virtual-machine", Profiles: []string{"default"}, Pool: "default",
		Devices: map[string]map[string]string{"root": {"type": "disk", "path": "/", "pool": "default", "size": "5GiB"}}}
}

func TestSanitizeIndex(t *testing.T) {
	facts := &importFacts{}
	out, err := sanitizeIndex([]byte(evilIndex), testSafe(), facts)
	if err != nil {
		t.Fatal(err)
	}
	if !facts.PlainSeed {
		t.Error("seed device not noticed")
	}
	for _, bad := range []string{"raw.", "privileged", "shadow", "/etc", "/host", "autostart", "vfio", "idmap", "hwaddr", "volatile.bad", "user.foo", "pwn", "TiB", "mount_options", "gpu", "usb", "expanded", "../"} {
		if strings.Contains(string(out), bad) {
			t.Errorf("sanitized index still contains %q:\n%s", bad, out)
		}
	}
	var doc struct {
		Name      string
		Type      string
		Snapshots []any
		Config    struct {
			Container struct {
				Name     string
				Profiles []string
				Config   map[string]string
				Devices  map[string]map[string]string
			}
			Volume struct {
				Config map[string]string
			}
		}
	}
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	c := doc.Config.Container
	if doc.Name != "evil" || doc.Type != "virtual-machine" || len(doc.Snapshots) != 0 || strings.Join(c.Profiles, ",") != "default" {
		t.Errorf("%+v", doc)
	}
	if len(c.Devices) != 1 || c.Devices["root"]["size"] != "5GiB" {
		t.Errorf("devices %v", c.Devices)
	}
	want := map[string]string{"image.os": "Debian", "volatile.uuid": "f3bb03cc-6929-4320-b904-e58294002511", "security.secureboot": "false", "cloud-init.user-data": "#cloud-config\n"}
	if len(c.Config) != len(want) {
		t.Errorf("config %v", c.Config)
	}
	for k, v := range want {
		if c.Config[k] != v {
			t.Errorf("config[%s] = %q", k, c.Config[k])
		}
	}
	if v := doc.Config.Volume.Config; len(v) != 2 || v["block.filesystem"] != "ext4" {
		t.Errorf("volume config %v", v)
	}
	// Wrong instance type.
	s := testSafe()
	s.Type = "container"
	if _, err := sanitizeIndex([]byte(evilIndex), s, &importFacts{}); err == nil {
		t.Error("type mismatch accepted")
	}
	if _, err := sanitizeIndex([]byte("name: [unterminated"), testSafe(), &importFacts{}); err == nil {
		t.Error("garbage accepted")
	}
}

func TestSanitizeBackupYAML(t *testing.T) {
	raw := "container:\n  name: evil\n  type: virtual-machine\n  config: {raw.lxc: x, image.os: Debian}\n  devices: {h: {type: disk, source: /}}\npool: {config: {source: /etc}, name: p, driver: dir}\nvolume: {name: evil, config: {zfs.pool_name: x}}\n"
	out, err := sanitizeBackupYAML([]byte(raw), testSafe(), &importFacts{})
	if err != nil {
		t.Fatal(err)
	}
	if s := string(out); strings.Contains(s, "raw.lxc") || strings.Contains(s, "source") || strings.Contains(s, "zfs") || !strings.Contains(s, "image.os") {
		t.Errorf("%s", out)
	}
}

type entry struct {
	hdr  tar.Header
	data string
}

func makeTar(t *testing.T, ents []entry) []byte {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range ents {
		h := e.hdr
		if h.Typeflag == 0 || h.Typeflag == tar.TypeReg {
			h.Typeflag, h.Size = tar.TypeReg, int64(len(e.data))
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func readTar(t *testing.T, b []byte) map[string]string {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	got := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return got
		}
		if err != nil {
			t.Fatal(err)
		}
		d, _ := io.ReadAll(tr)
		got[h.Name] = string(d)
	}
}

func goodTar(t *testing.T, extra ...entry) []byte {
	long := "backup/virtual-machine/rootfs/" + strings.Repeat("d/", 80) + "file with a very long name.txt"
	ents := []entry{
		{hdr: tar.Header{Name: "backup/index.yaml"}, data: evilIndex},
		{hdr: tar.Header{Name: "backup/virtual-machine", Typeflag: tar.TypeDir, Mode: 0o700}},
		{hdr: tar.Header{Name: "backup/virtual-machine/backup.yaml", Mode: 0o400}, data: "container:\n  name: evil\n  type: virtual-machine\n  config: {raw.qemu: x}\n"},
		{hdr: tar.Header{Name: "backup/virtual-machine/metadata.yaml"}, data: "architecture: x86_64\n"},
		{hdr: tar.Header{Name: long}, data: "long path content"},
		{hdr: tar.Header{Name: "backup/virtual-machine.img", Mode: 0o600}, data: strings.Repeat("\x00disk", 300000)},
		{hdr: tar.Header{Name: "backup/virtual-machine/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"}},
		{hdr: tar.Header{Name: "backup/virtual-machine/hard", Typeflag: tar.TypeLink, Linkname: "backup/virtual-machine/metadata.yaml"}},
	}
	return makeTar(t, append(ents, extra...))
}

func TestSanitizeBackupPassesDataThrough(t *testing.T) {
	in := goodTar(t)
	var out bytes.Buffer
	facts, err := sanitizeBackup(bytes.NewReader(in), &out, testSafe())
	if err != nil {
		t.Fatal(err)
	}
	if !facts.PlainSeed {
		t.Error("facts")
	}
	got := readTar(t, out.Bytes())
	if strings.Contains(got["backup/index.yaml"], "raw.") || strings.Contains(got["backup/virtual-machine/backup.yaml"], "raw.") {
		t.Errorf("config not sanitized: %v", got)
	}
	if got["backup/virtual-machine.img"] != strings.Repeat("\x00disk", 300000) {
		t.Error("disk image changed")
	}
	if got["backup/virtual-machine/metadata.yaml"] != "architecture: x86_64\n" {
		t.Error("metadata changed")
	}
	long := "backup/virtual-machine/rootfs/" + strings.Repeat("d/", 80) + "file with a very long name.txt"
	if got[long] != "long path content" {
		t.Error("long name entry lost")
	}
	if _, ok := got["backup/virtual-machine/link"]; !ok {
		t.Error("symlink lost")
	}

	// Other compressions of the input.
	var zb bytes.Buffer
	zw, _ := zstd.NewWriter(&zb)
	zw.Write(in)
	zw.Close()
	var gb bytes.Buffer
	gw := gzip.NewWriter(&gb)
	gw.Write(in)
	gw.Close()
	for name, src := range map[string][]byte{"zstd": zb.Bytes(), "gzip": gb.Bytes()} {
		var o bytes.Buffer
		if _, err := sanitizeBackup(bytes.NewReader(src), &o, testSafe()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if g := readTar(t, o.Bytes()); strings.Contains(g["backup/index.yaml"], "raw.") {
			t.Errorf("%s: not sanitized", name)
		}
	}
}

func TestSanitizeBackupLargePAXSize(t *testing.T) {
	// A 9 GiB entry (octal size field overflows: PAX size record) of zeros
	// must be passed through; produce it from a reader, not memory.
	var head bytes.Buffer
	tw := tar.NewWriter(&head)
	tw.WriteHeader(&tar.Header{Name: "backup/index.yaml", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(evilIndex))})
	tw.Write([]byte(evilIndex))
	const big = int64(9 << 30)
	if err := tw.WriteHeader(&tar.Header{Name: "backup/virtual-machine.img", Typeflag: tar.TypeReg, Mode: 0o600, Size: big, Format: tar.FormatPAX}); err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	go func() {
		pw.Write(head.Bytes())
		zero := make([]byte, 1<<20)
		for n := int64(0); n < big; n += int64(len(zero)) {
			if _, err := pw.Write(zero); err != nil {
				return
			}
		}
		pw.Write(make([]byte, 1024))
		pw.Close()
	}()
	var out countingDiscard
	if _, err := sanitizeBackup(pr, &out, testSafe()); err != nil {
		t.Fatal(err)
	}
	if out.n == 0 || out.n > 100<<20 {
		t.Fatalf("output size %d", out.n)
	}
}

type countingDiscard struct{ n int64 }

func (c *countingDiscard) Write(b []byte) (int, error) { c.n += int64(len(b)); return len(b), nil }

func TestSanitizeBackupRefusals(t *testing.T) {
	idx := entry{hdr: tar.Header{Name: "backup/index.yaml"}, data: evilIndex}
	cases := map[string][]entry{
		"no index":      {{hdr: tar.Header{Name: "backup/other"}, data: "x"}},
		"outside":       {idx, {hdr: tar.Header{Name: "etc/cron.d/x"}, data: "x"}},
		"dotdot":        {idx, {hdr: tar.Header{Name: "backup/../../etc/cron.d/x"}, data: "x"}},
		"absolute":      {idx, {hdr: tar.Header{Name: "/etc/cron.d/x"}, data: "x"}},
		"hardlink out":  {idx, {hdr: tar.Header{Name: "backup/x", Typeflag: tar.TypeLink, Linkname: "/etc/shadow"}}},
		"hardlink up":   {idx, {hdr: tar.Header{Name: "backup/x", Typeflag: tar.TypeLink, Linkname: "backup/../../etc/shadow"}}},
		"device":        {idx, {hdr: tar.Header{Name: "backup/dev", Typeflag: tar.TypeBlock, Devmajor: 8}}},
		"index is link": {{hdr: tar.Header{Name: "backup/index.yaml", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}}},
	}
	for name, ents := range cases {
		var out bytes.Buffer
		if _, err := sanitizeBackup(bytes.NewReader(makeTar(t, ents)), &out, testSafe()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Not a tar at all, truncated tar.
	if _, err := sanitizeBackup(strings.NewReader("incus-backup-tarball"), io.Discard, testSafe()); err == nil {
		t.Error("garbage accepted")
	}
	in := goodTar(t)
	if _, err := sanitizeBackup(bytes.NewReader(in[:len(in)/2]), io.Discard, testSafe()); err == nil {
		t.Error("truncated tar accepted")
	}
	// Only the first index.yaml counts, a second one is dropped.
	dup := makeTar(t, []entry{idx, {hdr: tar.Header{Name: "backup/index.yaml"}, data: "name: x\nconfig:\n  container: {raw.lxc: a}\n"}})
	var out bytes.Buffer
	if _, err := sanitizeBackup(bytes.NewReader(dup), &out, testSafe()); err != nil {
		t.Fatal(err)
	}
	zr, _ := gzip.NewReader(&out)
	n := 0
	tr := tar.NewReader(zr)
	for {
		if _, err := tr.Next(); err != nil {
			break
		}
		n++
	}
	if n != 1 {
		t.Errorf("%d index entries", n)
	}
}

func TestSafeConfigValue(t *testing.T) {
	for k, v := range map[string]string{
		"raw.lxc": "x", "security.privileged": "true", "security.nesting": "true", "boot.autostart": "true",
		"volatile.idmap.base": "0", "volatile.idmap.next": "[]", "volatile.eth0.hwaddr": "00:11:22:33:44:55", "volatile.last_state.idmap": "[]",
		"volatile.uuid": "../x", "volatile.base_image": "abc", "user.x": "y", "limits.cpu": "100", "image.os": "a\nb", "security.secureboot": "maybe",
		"environment.X": "y", "linux.kernel_modules": "x",
	} {
		if safeConfigValue(k, v) {
			t.Errorf("%s=%q allowed", k, v)
		}
	}
	for k, v := range map[string]string{
		"image.os": "Debian", "volatile.uuid": "f3bb03cc-6929-4320-b904-e58294002511", "security.secureboot": "true",
		"volatile.cloud-init.instance-id": "iid-1", "volatile.apply_template": "create",
	} {
		if !safeConfigValue(k, v) {
			t.Errorf("%s=%q refused", k, v)
		}
	}
}
