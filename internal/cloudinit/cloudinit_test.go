package cloudinit

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/kdomanski/iso9660"
	"gopkg.in/yaml.v3"
)

func TestLinuxSeedISO(t *testing.T) {
	s, err := ForProfile("cloud-init", Params{InstanceID: "id1", Hostname: "box", Password: "pw-1", SSHKeys: []string{"ssh-ed25519 AAA x"}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(s.UserData, []byte("#cloud-config\n")) {
		t.Fatal("missing header")
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(s.UserData, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["hostname"] != "box" || cfg["ssh_pwauth"] != true {
		t.Fatalf("cfg %v", cfg)
	}
	iso, err := s.ISO()
	if err != nil {
		t.Fatal(err)
	}
	img, err := iso9660.OpenImage(bytes.NewReader(iso))
	if err != nil {
		t.Fatal(err)
	}
	label, _ := img.Label()
	if !strings.EqualFold(label, "cidata") {
		t.Fatalf("label %q", label)
	}
	root, _ := img.RootDir()
	kids, _ := root.GetChildren()
	names := map[string]string{}
	for _, k := range kids {
		b, _ := io.ReadAll(k.Reader())
		names[k.Name()] = string(b)
	}
	if !strings.Contains(names["user-data"], "#cloud-config") || !strings.Contains(names["meta-data"], "instance-id: id1") {
		t.Fatalf("files %v", names)
	}
}

func TestWindowsSeedQuoting(t *testing.T) {
	s, _ := ForProfile("cloudbase-init", Params{InstanceID: "i", Hostname: "win", Password: "a'b", ProductKey: "AAAAA-BBBBB", SSHKeys: []string{"k"}})
	u := string(s.UserData)
	for _, want := range []string{"#ps1_sysnative", "$pw = 'a''b'", "/ipk $key", "administrators_authorized_keys", "UserAuthentication -Value 1"} {
		if !strings.Contains(u, want) {
			t.Errorf("missing %q", want)
		}
	}
	if _, err := ForProfile("tart", Params{}); err == nil {
		t.Error("expected unsupported profile error")
	}
}

func TestLinuxTemplateExtras(t *testing.T) {
	p := Params{InstanceID: "x", Hostname: "h", User: "u", Password: "p", Packages: []string{"openssh-server"}}.
		WithTemplate(map[string]string{"cloudinit.packages": "xrdp, task-gnome-desktop", "cloudinit.script": "echo hi\n"})
	s, err := Linux(p)
	if err != nil {
		t.Fatal(err)
	}
	ud := string(s.UserData)
	for _, want := range []string{"- openssh-server", "- xrdp", "- task-gnome-desktop", "/var/lib/tossbox/setup.sh", "echo hi", "tossbox-setup.log"} {
		if !strings.Contains(ud, want) {
			t.Errorf("user-data lacks %q:\n%s", want, ud)
		}
	}
}

func TestLinuxGPUForceProbe(t *testing.T) {
	seed, err := Linux(Params{InstanceID: "d1", Hostname: "h", User: "u", Password: "p", GPUForceProbe: "4692"})
	if err != nil {
		t.Fatal(err)
	}
	ud := string(seed.UserData)
	for _, want := range []string{"/etc/modprobe.d/tossbox-gpu.conf", "options xe force_probe=4692", "options i915 force_probe=!4692", "modprobe xe"} {
		if !strings.Contains(ud, want) {
			t.Errorf("missing %q in\n%s", want, ud)
		}
	}
	if seed, _ := Linux(Params{InstanceID: "d1", Hostname: "h", User: "u", Password: "p"}); strings.Contains(string(seed.UserData), "force_probe") {
		t.Error("force_probe without GPU")
	}
}

func TestLinuxFileTransfer(t *testing.T) {
	seed, err := Linux(Params{InstanceID: "d1", Hostname: "h", User: "u", Password: "p"})
	if err != nil {
		t.Fatal(err)
	}
	ud := string(seed.UserData)
	for _, want := range []string{"- rsync", "Subsystem sftp internal-sftp", "sshd -T"} {
		if !strings.Contains(ud, want) {
			t.Errorf("missing %q in\n%s", want, ud)
		}
	}
}

func isoFiles(t *testing.T, iso []byte) (string, map[string]string) {
	t.Helper()
	img, err := iso9660.OpenImage(bytes.NewReader(iso))
	if err != nil {
		t.Fatal(err)
	}
	label, _ := img.Label()
	root, _ := img.RootDir()
	kids, _ := root.GetChildren()
	files := map[string]string{}
	for _, k := range kids {
		b, _ := io.ReadAll(k.Reader())
		files[k.Name()] = string(b)
	}
	return label, files
}

func TestFreeBSDSeed(t *testing.T) {
	s, err := ForProfile("cloud-init", Params{Family: "bsd", InstanceID: "id1", Hostname: "fbsd", User: "tb", Password: "pw",
		SSHKeys: []string{"ssh-ed25519 AAA x"}, Packages: []string{"git"}, Script: "echo hi\n"})
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Users []struct {
			Name, Shell, Sudo string
			Keys              []string `yaml:"ssh_authorized_keys"`
		}
		Packages []string
		Runcmd   []any
		Pwauth   bool `yaml:"ssh_pwauth"`
		Chpasswd struct {
			Users []map[string]string
		}
	}
	if err := yaml.Unmarshal(s.UserData, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Users) != 1 || cfg.Users[0].Shell != "/bin/sh" || cfg.Users[0].Sudo != "ALL=(ALL) NOPASSWD:ALL" || len(cfg.Users[0].Keys) != 1 {
		t.Fatalf("users %+v", cfg.Users)
	}
	if strings.Join(cfg.Packages, " ") != "sudo rsync qemu-guest-agent git" || !cfg.Pwauth {
		t.Fatalf("packages %v", cfg.Packages)
	}
	if c := cfg.Chpasswd.Users; len(c) != 1 || c[0]["password"] != "pw" || c[0]["type"] != "text" {
		t.Fatalf("chpasswd %v", c)
	}
	var cmds []string
	for _, c := range cfg.Runcmd {
		str, ok := c.(string)
		if !ok {
			t.Fatalf("runcmd entries must be strings for nuageinit: %#v", c)
		}
		cmds = append(cmds, str)
	}
	all := strings.Join(cmds, "\n")
	for _, want := range []string{"sysrc sshd_enable=YES; service sshd restart", "service qemu-guest-agent start", "/bin/sh /root/tossbox-setup.sh"} {
		if !strings.Contains(all, want) {
			t.Errorf("runcmd lacks %q: %v", want, cmds)
		}
	}
	if strings.Contains(string(s.UserData), "bash") || strings.Contains(string(s.UserData), "systemctl") {
		t.Errorf("Linux-isms in BSD seed:\n%s", s.UserData)
	}
}

func TestOpenBSDSeed(t *testing.T) {
	s, err := ForProfile("openbsd", Params{InstanceID: "dev-1", Hostname: "obsd", User: "tossbox", Password: "p w'$x",
		SSHKeys: []string{"ssh-ed25519 AAA a", "ssh-rsa BBB b"}, Packages: []string{"git", "vim--no_x11"}, Script: "echo hi\n"})
	if err != nil {
		t.Fatal(err)
	}
	iso, err := s.ISO()
	if err != nil {
		t.Fatal(err)
	}
	label, files := isoFiles(t, iso)
	if !strings.EqualFold(label, "tbseed") {
		t.Fatalf("label %q", label)
	}
	want := map[string]string{
		"instance_id": "dev-1\n", "hostname": "obsd\n", "user": "tossbox\n", "password": "p w'$x\n",
		"ssh_keys": "ssh-ed25519 AAA a\nssh-rsa BBB b\n", "packages": "git vim--no_x11\n", "setup.sh": "echo hi\n",
	}
	if len(files) != len(want) {
		t.Fatalf("files %v", files)
	}
	for n, c := range want {
		if files[n] != c {
			t.Errorf("%s = %q, want %q", n, files[n], c)
		}
	}
	// Optional files are left out.
	s, _ = OpenBSD(Params{InstanceID: "i", Hostname: "h", User: "u", Password: "p"})
	if len(s.Files) != 4 {
		t.Errorf("files %v", s.Files)
	}
	for _, p := range []Params{
		{InstanceID: "i", Hostname: "h", User: "u", Password: "a\nb"},
		{InstanceID: "i", Hostname: "h\nx", User: "u", Password: "p"},
		{InstanceID: "i", Hostname: "h", User: "u;rm", Password: "p"},
		{InstanceID: "i", Hostname: "h", User: "u", Password: "p", SSHKeys: []string{"k\nl"}},
		{InstanceID: "i", Hostname: "h", User: "u"},
	} {
		if _, err := OpenBSD(p); err == nil {
			t.Errorf("expected error for %+v", p)
		}
	}
}

func TestSeedNetworkConfig(t *testing.T) {
	s, err := ForProfile("cloud-init", Params{InstanceID: "id1", Hostname: "box"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.FileMap()["network-config"]; ok {
		t.Fatal("network-config without one set")
	}
	s.NetworkConfig = []byte("version: 2\n")
	if got := string(s.FileMap()["network-config"]); got != "version: 2\n" {
		t.Fatalf("files: %q", got)
	}
	iso, err := s.ISO()
	if err != nil {
		t.Fatal(err)
	}
	_, files := isoFiles(t, iso)
	names := map[string]bool{}
	for n := range files {
		names[strings.ToLower(n)] = true
	}
	if !names["network-config"] || !names["meta-data"] || !names["user-data"] {
		t.Fatalf("iso files: %v", names)
	}
}

func TestHostnameValidation(t *testing.T) {
	for _, h := range []string{"box", "tb-it-d1", "a.b.example.com", "A1", ""} {
		if err := ValidHostname(h); err != nil {
			t.Errorf("%q: %v", h, err)
		}
	}
	for _, h := range []string{"-x", "x-", "a b", "a;rm -rf /", "a\nb", "a$(id)", "a'b", "a..b", ".a", "a.", "\u00fcber", strings.Repeat("a", 64), "a`b`"} {
		if ValidHostname(h) == nil {
			t.Errorf("%q accepted", h)
		}
	}
}

func TestLinuxHyperVGuest(t *testing.T) {
	has := func(p Params) bool {
		s, err := Linux(p)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(s.UserData), "hyperv-daemons") && strings.Contains(string(s.UserData), "linux-cloud-tools-virtual")
	}
	if has(Params{InstanceID: "a", Hostname: "h", User: "u", Password: "p"}) {
		t.Error("hyperv daemons installed on non-hyperv hosts")
	}
	if !has(Params{InstanceID: "a", Hostname: "h", User: "u", Password: "p", HyperVGuest: true}) {
		t.Error("hyperv daemons missing")
	}
}
