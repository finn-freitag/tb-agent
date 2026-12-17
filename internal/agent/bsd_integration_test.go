//go:build integration

// Real end-to-end tests of the BSD guest profiles with the libvirt driver:
//
//	TB_IT_DATA_DIR=/some/dir go test -tags integration -run TestLibvirtFreeBSD -v -timeout 40m ./internal/agent
//	TB_IT_DATA_DIR=/some/dir TB_IT_OPENBSD_IMAGE=local:tossbox-openbsd-8.0-x86_64.qcow2 \
//	  go test -tags integration -run TestLibvirtOpenBSD -v -timeout 40m ./internal/agent
//
// FreeBSD: the official BASIC-CLOUDINIT image with the nuageinit seed.
// OpenBSD: an image built with tb-templates packer/openbsd, copied to
// <data_dir>/images/. Both check password and SSH key logins through the
// agent's port forward, passwordless sudo/doas, the host name and the
// setup script, then destroy the VM.
package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"golang.org/x/crypto/ssh"

	"github.com/finn-freitag/tb-agent/internal/config"
	"github.com/finn-freitag/tb-agent/internal/driver"
	_ "github.com/finn-freitag/tb-agent/internal/driver/libvirt"
	"github.com/finn-freitag/tb-agent/internal/images"
	"github.com/finn-freitag/tb-agent/internal/licenses"
)

func TestLibvirtFreeBSD(t *testing.T) {
	url := os.Getenv("TB_IT_FREEBSD_IMAGE")
	if url == "" {
		url = "https://download.freebsd.org/releases/VM-IMAGES/15.2-RELEASE/amd64/Latest/FreeBSD-15.2-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2.xz"
	}
	runBSD(t, &agentv1.TemplateSpec{Id: "freebsd-15", Family: "bsd", GuestProfile: "cloud-init", Readiness: "ssh", DefaultUser: "tossbox",
		Image:  &agentv1.ImageSpec{Url: url, Format: "qcow2"},
		Params: map[string]string{"os_variant": "freebsd14.0", "cloudinit.script": "echo setup-ran > /var/tmp/tb-setup\n"}},
		1024, "sudo -n true && echo priv-ok")
}

func TestLibvirtOpenBSD(t *testing.T) {
	url := os.Getenv("TB_IT_OPENBSD_IMAGE")
	if url == "" {
		t.Skip("TB_IT_OPENBSD_IMAGE not set (local:<file> built with tb-templates packer/openbsd)")
	}
	params := map[string]string{"os_variant": "openbsd7.6", "cloudinit.script": "echo setup-ran > /var/tmp/tb-setup\n"}
	if m := os.Getenv("TB_IT_CPU_MODE"); m != "" {
		params["cpu_mode"] = m
	}
	runBSD(t, &agentv1.TemplateSpec{Id: "openbsd-8-0", Family: "bsd", GuestProfile: "openbsd", Readiness: "ssh", DefaultUser: "tossbox",
		Image: &agentv1.ImageSpec{Url: url, Format: "qcow2"}, Params: params},
		768, "doas -n true && echo priv-ok")
}

func runBSD(t *testing.T, tpl *agentv1.TemplateSpec, ramMB int64, privCmd string) {
	dataDir := os.Getenv("TB_IT_DATA_DIR")
	if dataDir == "" {
		t.Skip("TB_IT_DATA_DIR not set")
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	img, err := images.New(dataDir+"/images", log)
	if err != nil {
		t.Fatal(err)
	}
	lic, _ := licenses.New(map[string]config.LicensePool{}, dataDir)
	drv, err := driver.New("libvirt", driver.Env{NodeName: "it", DataDir: dataDir, Images: img, Licenses: lic, Log: log}, nil)
	if err != nil {
		t.Fatal(err)
	}
	fwd := NewForwarder("127.0.0.1", nil, log)
	m := NewManager(log, map[string]driver.Driver{"libvirt": drv}, lic, newStore(t.TempDir()), fwd)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	rand.Read(b)
	id := "it-" + hex.EncodeToString(b)
	pwb := make([]byte, 12)
	rand.Read(pwb)
	password := hex.EncodeToString(pwb)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	signer, _ := ssh.NewSignerFromKey(priv)
	sshPort := freePort(t)
	hostname := "tb-it-" + tpl.GetId()
	spec := &agentv1.DeviceSpec{
		DeviceId: id, Hostname: hostname, Driver: "libvirt", Revision: 1, Power: agentv1.PowerState_POWER_STATE_RUNNING,
		Template:          tpl,
		Resources:         &agentv1.Resources{Vcpus: 1, RamMb: ramMB, StorageGb: 16},
		Services:          []*agentv1.ServiceSpec{{Name: "ssh", InternalPort: 22, PublicPort: sshPort, Username: "tossbox", Password: password}},
		SshAuthorizedKeys: []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))},
	}
	t.Cleanup(func() { _ = drv.Destroy(context.Background(), id) })

	start := time.Now()
	m.Apply(spec)
	waitState(t, m, id, 25*time.Minute, func(s *agentv1.DeviceStatus) bool {
		return s.State == agentv1.DeviceState_DEVICE_STATE_RUNNING && s.Ready
	})
	t.Logf("device ready after %s", time.Since(start).Round(time.Second))

	addr := fmt.Sprintf("127.0.0.1:%d", sshPort)
	cmd := "hostname; " + privCmd + "; cat /var/tmp/tb-setup"
	var out string
	deadline := time.Now().Add(10 * time.Minute)
	for {
		out, err = sshRun(addr, "tossbox", password, cmd)
		if err == nil && strings.Contains(out, "setup-ran") || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Second)
	}
	if err != nil || !strings.Contains(out, "setup-ran") {
		diag, _ := sshRun(addr, "tossbox", password, "ls -la /root /var/log 2>&1 | tail -30; tail -30 /var/log/tossbox-setup.log /var/log/cloud-init*.log /var/log/messages 2>&1")
		t.Logf("diagnostics:\n%s", diag)
	}
	if err != nil {
		t.Fatalf("ssh with password: %v (%q)", err, out)
	}
	for _, want := range []string{hostname, "priv-ok", "setup-ran"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q: %q", want, out)
		}
	}
	t.Logf("password login ok: %q", out)

	cl, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "tossbox", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("ssh with key: %v", err)
	}
	cl.Close()
	t.Log("key login ok")

	m.Delete(id)
	waitGone(t, m, id, 5*time.Minute)
	assertNothingLeft(t, id)
	t.Log("destroyed, nothing left behind")
}
