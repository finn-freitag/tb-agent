package hyperv

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

func outboundAllows(rs []aclRule) []aclRule {
	var out []aclRule
	for _, r := range rs {
		if r.Action == "Allow" && r.Direction == "Outbound" {
			out = append(out, r)
		}
	}
	return out
}

// The DHCP exception must not be a channel to arbitrary hosts.
func TestOfflineDHCPRestricted(t *testing.T) {
	h := setup(t, qcowImage(t, ""), func(c *Config) { c.NATSubnet = "192.168.252.0/24" })
	allows := outboundAllows(h.d.aclRules(driver.PolicyOffline))
	if len(allows) != 2 {
		t.Fatalf("offline outbound allows: %+v", allows)
	}
	var dests []string
	for _, r := range allows {
		if r.Protocol != "UDP" || r.LocalPort != 68 || r.RemotePort != 67 || r.RemoteIP == "" {
			t.Errorf("DHCP rule not restricted: %+v", r)
		}
		dests = append(dests, r.RemoteIP)
	}
	slices.Sort(dests)
	if !slices.Equal(dests, []string{"192.168.252.1/32", "255.255.255.255/32"}) {
		t.Errorf("DHCP destinations: %v", dests)
	}
	// Without a managed switch only the broadcast address is allowed.
	h = setup(t, qcowImage(t, ""), nil)
	if a := outboundAllows(h.d.aclRules(driver.PolicyOffline)); len(a) != 1 || a[0].RemoteIP != "255.255.255.255/32" {
		t.Errorf("default switch DHCP: %+v", a)
	}
}

func TestInternetPolicyIPv6(t *testing.T) {
	denies := func(c Config) []string {
		h := setup(t, qcowImage(t, ""), func(x *Config) { *x = c; x.Path = t.TempDir() })
		var out []string
		for _, r := range h.d.aclRules(driver.PolicyInternet) {
			if r.Action == "Deny" && r.RemoteIP != "" {
				out = append(out, r.RemoteIP)
			}
		}
		return out
	}
	def := denies(Config{})
	for _, w := range []string{"fe80::/10", "fc00::/7", "::/0"} {
		if !slices.Contains(def, w) {
			t.Errorf("default does not deny %s: %v", w, def)
		}
	}
	al := denies(Config{AllowIPv6: true, DenyNets: []string{"2001:db8:1::/48"}})
	if slices.Contains(al, "::/0") || !slices.Contains(al, "fe80::/10") || !slices.Contains(al, "2001:db8:1::/48") {
		t.Errorf("allow_ipv6: %v", al)
	}
	if _, err := New(driver.Env{}, Config{Path: t.TempDir(), DenyNets: []string{"lan"}}, newFakePS(t)); err == nil {
		t.Error("invalid deny_nets accepted")
	}
}

// The restore script must keep the old disk until the copy is verified.
func TestRestoreScriptCopiesBeforeRemoving(t *testing.T) {
	s := scriptRestore
	idx := func(sub string) int {
		i := strings.Index(s, sub)
		if i < 0 {
			t.Fatalf("restore script lacks %q", sub)
		}
		return i
	}
	if strings.Contains(s, "Remove-Item -LiteralPath $old.Path") {
		t.Error("restore deletes the old disk directly")
	}
	copyAt, freeAt, verifyAt := idx("Copy-Item -LiteralPath $A.src -Destination $new"), idx("$free -lt $need"), idx("Get-VHD -Path $new")
	detachAt, swapAt, dropAt := idx("Remove-VMHardDiskDrive"), idx("Move-Item -LiteralPath $new"), strings.LastIndex(s, "Remove-Item -LiteralPath $bak")
	if !(freeAt < copyAt && copyAt < verifyAt && verifyAt < detachAt && detachAt < swapAt && swapAt < dropAt) {
		t.Errorf("order: free %d copy %d verify %d detach %d swap %d drop %d", freeAt, copyAt, verifyAt, detachAt, swapAt, dropAt)
	}
	idx("Move-Item -LiteralPath $bak -Destination $A.disk") // rollback
}

// Backup checkpoints are unique and stale ones are cleaned up.
func TestBackupCheckpointUnique(t *testing.T) {
	if strings.Contains(scriptBackup, "'tb-backup'") {
		t.Error("fixed checkpoint name")
	}
	for _, want := range []string{"NewGuid", "-Passthru", "tb-backup*", "AddHours(-12)"} {
		if !strings.Contains(scriptBackup, want) {
			t.Errorf("backup script lacks %q", want)
		}
	}
}

func TestFirmwareParams(t *testing.T) {
	h := setup(t, qcowImage(t, ""), nil)
	s := windowsSpec("fw")
	for _, c := range []struct {
		params map[string]string
		device map[string]string
		sb     string
		tpm    bool
		bad    bool
	}{
		{nil, nil, templateWindows, true, false},
		{map[string]string{"secure_boot": "false", "tpm": "false"}, nil, "off", false, false},
		{map[string]string{"secure_boot": "false"}, map[string]string{"hyperv.secure_boot": "on"}, templateWindows, true, false},
		{map[string]string{"tpm": "false", "hyperv.tpm": "true"}, nil, templateWindows, true, false},
		{map[string]string{"tpm": "perhaps"}, nil, "", false, true},
	} {
		s.Template.Params, s.Params = c.params, c.device
		sb, tpm, err := h.d.firmware(s)
		if (err != nil) != c.bad || sb != c.sb || tpm != c.tpm {
			t.Errorf("%v %v: got %q %v %v", c.params, c.device, sb, tpm, err)
		}
	}
	l := linuxSpec("l")
	l.Template.Params = map[string]string{"tpm": "true", "secure_boot": "false"}
	if sb, tpm, err := h.d.firmware(l); err != nil || sb != "off" || !tpm {
		t.Errorf("linux: %q %v %v", sb, tpm, err)
	}
}

func TestSeedISOOwnerOnly(t *testing.T) {
	h := setup(t, qcowImage(t, ""), nil)
	if err := h.d.Ensure(context.Background(), linuxSpec("seed"), nop); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(h.d.seedPath("seed"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("seed ISO (contains the password) mode %v", fi.Mode().Perm())
	}
}

// A qcow2 base image that names a backing file must not reach qemu-img.
func TestEnsureBaseRefusesBackingFile(t *testing.T) {
	h := setup(t, qcowImage(t, "/etc/hostname"), nil)
	err := h.d.Ensure(context.Background(), linuxSpec("evil1"), nop)
	if err == nil || !strings.Contains(err.Error(), "backing file") {
		t.Fatalf("image with a backing file accepted: %v", err)
	}
	if len(h.qemuArgs) != 0 {
		t.Fatalf("qemu-img ran: %v", h.qemuArgs)
	}
}
