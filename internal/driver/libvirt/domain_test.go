package libvirt

import (
	"context"
	"path/filepath"

	"encoding/xml"
	golibvirt "github.com/digitalocean/go-libvirt"
	"github.com/finn-freitag/tb-agent/internal/driver"
	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"strings"
	"testing"
)

func TestRenderDomainPortIsolation(t *testing.T) {
	p := domainParams{Name: "tb-d1", DeviceID: "d1", MemoryMB: 1024, VCPUs: 1, Machine: "q35", CPUMode: "host-passthrough",
		DiskPath: "/x.qcow2", DiskBus: "virtio", NetModel: "virtio", Video: "virtio", Network: "default", VNCListen: "127.0.0.1"}
	for _, iso := range []bool{true, false} {
		p.IsolatePorts = iso
		out, err := renderDomain(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := xml.Unmarshal([]byte(out), new(struct{})); err != nil {
			t.Fatalf("invalid XML: %v\n%s", err, out)
		}
		if got := strings.Contains(out, "<port isolated='yes'/>"); got != iso {
			t.Errorf("isolate=%v: port element present=%v", iso, got)
		}
	}
}

func TestRenderDomainGPUAndEFI(t *testing.T) {
	p := domainParams{Name: "tb-d1", DeviceID: "d1", MemoryMB: 2048, VCPUs: 2, Machine: "q35", CPUMode: "host-passthrough",
		DiskPath: "/x.qcow2", DiskBus: "sata", NetModel: "e1000e", Video: "virtio", Network: "tossbox-offline", VNCListen: "127.0.0.1",
		EFI: true, VirGL: true, RenderNode: "/dev/dri/renderD128"}
	out, err := renderDomain(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal([]byte(out), new(struct{})); err != nil {
		t.Fatalf("invalid XML: %v\n%s", err, out)
	}
	for _, want := range []string{"<os firmware='efi'>", "name='secure-boot'", "<graphics type='egl-headless'>", "rendernode='/dev/dri/renderD128'",
		"accel3d='yes'", "<source network='tossbox-offline'/>", "<model type='e1000e'/>"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(out, "device='cdrom'") {
		t.Error("no seed ISO expected")
	}

	p.VirGL, p.HostdevPCI, p.EFI = false, "0000:00:02.3", false
	out, _ = renderDomain(p)
	if !strings.Contains(out, "<address domain='0x0000' bus='0x00' slot='0x02' function='0x3'/>") || strings.Contains(out, "egl-headless") {
		t.Errorf("hostdev not rendered:\n%s", out)
	}
}

func TestOfflineNetworkXML(t *testing.T) {
	out, err := offlineNetworkXML("tossbox-offline", "192.168.251.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "<forward") || !strings.Contains(out, "<dns enable='no'/>") || !strings.Contains(out, "range start='192.168.251.2' end='192.168.251.254'") {
		t.Fatalf("bad network:\n%s", out)
	}
	if _, err := offlineNetworkXML("x", "10.0.0.0/16"); err == nil {
		t.Fatal("non-/24 subnet accepted")
	}
}

func TestIsNoNetwork(t *testing.T) {
	if !isNoNetwork(golibvirt.Error{Code: uint32(golibvirt.ErrNoNetwork)}) || isNoNetwork(golibvirt.Error{Code: uint32(golibvirt.ErrNoDomain)}) {
		t.Fatal("isNoNetwork")
	}
}

type fakeGPU struct {
	node string
	vfs  []string
}

func (f fakeGPU) RenderNode() string             { return f.node }
func (f fakeGPU) VFs() []string                  { return f.vfs }
func (f fakeGPU) Acquire(string) (string, error) { return "", nil }
func (f fakeGPU) Release(string)                 {}

func TestCapabilitiesGPU(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock") // no libvirt: unhealthy, GPU fields still reported
	cases := []struct {
		gpu   string
		env   fakeGPU
		mode  string
		slots int32
		note  string
	}{
		{"sriov", fakeGPU{vfs: []string{"0000:00:02.1", "0000:00:02.2"}}, "sriov", 2, ""},
		{"sriov", fakeGPU{}, "", 0, "no SR-IOV virtual functions"},
		{"virgl", fakeGPU{node: "/dev/dri/renderD128"}, "virgl", -1, ""},
		{"virgl", fakeGPU{}, "", 0, "no render node"},
		{"", fakeGPU{node: "/dev/dri/renderD128"}, "", 0, ""},
	}
	for _, c := range cases {
		d, err := New(driver.Env{GPU: c.env}, Config{Socket: sock, GPU: c.gpu})
		if err != nil {
			t.Fatal(err)
		}
		caps := d.Capabilities(context.Background())
		if caps.GpuMode != c.mode || caps.GpuSlots != c.slots || (c.note != "") != strings.Contains(caps.Message, "gpu:") || !strings.Contains(caps.Message, c.note) {
			t.Errorf("%s %+v: mode=%q slots=%d msg=%q", c.gpu, c.env, caps.GpuMode, caps.GpuSlots, caps.Message)
		}
	}
	if _, err := New(driver.Env{}, Config{GPU: "cuda"}); err == nil {
		t.Error("unknown gpu mode accepted")
	}
}

func TestRenderDomainArches(t *testing.T) {
	base := domainParams{Name: "tb-d1", DeviceID: "d1", Family: "linux", MemoryMB: 1024, VCPUs: 2, CPUMode: "host-passthrough",
		DiskPath: "/x.qcow2", ISOPath: "/seed.iso", DiskBus: "sata", NetModel: "virtio", Video: "vga", Network: "default", VNCListen: "127.0.0.1"}

	x86 := base
	x86.Machine = "q35"
	out, err := renderDomain(x86)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<type arch='x86_64' machine='q35'>hvm</type>", "<apic/>", "bus='sata'", "<model type='vga'/>"} {
		if !strings.Contains(out, want) {
			t.Errorf("x86: missing %q", want)
		}
	}
	for _, bad := range []string{"gic", "qemu-xhci", "firmware='efi'"} {
		if strings.Contains(out, bad) {
			t.Errorf("x86: unexpected %q", bad)
		}
	}

	arm := base
	arm.Arch, arm.Machine, arm.EFI = "aarch64", "virt", true
	arm.Loader, arm.NVRAMTemplate = "/usr/share/AAVMF/AAVMF_CODE.fd", "/usr/share/AAVMF/AAVMF_VARS.fd"
	out, err = renderDomain(arm)
	if err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal([]byte(out), new(struct{})); err != nil {
		t.Fatalf("invalid XML: %v\n%s", err, out)
	}
	for _, want := range []string{"<type arch='aarch64' machine='virt'>hvm</type>", "<gic version='host'/>", "type='pflash'>/usr/share/AAVMF/AAVMF_CODE.fd</loader>",
		"secure='no'", "<nvram template='/usr/share/AAVMF/AAVMF_VARS.fd'/>", "<controller type='scsi' model='virtio-scsi'/>", "<controller type='usb' model='qemu-xhci'/>",
		"<input type='keyboard' bus='usb'/>", "<model type='virtio'/>", "<target dev='sdz' bus='scsi'/>", "<target dev='sda' bus='scsi'/>",
		"<target type='serial' port='0'/>", "<cpu mode='host-passthrough'/>"} {
		if !strings.Contains(out, want) {
			t.Errorf("arm64: missing %q", want)
		}
	}
	for _, bad := range []string{"<apic/>", "hyperv", "timer", "'vga'", "'qxl'", "bus='sata'", "smm"} {
		if strings.Contains(out, bad) {
			t.Errorf("arm64: unexpected %q\n%s", bad, out)
		}
	}
	// Without explicit firmware paths: auto-selection, no secure-boot features.
	arm.Loader, arm.NVRAMTemplate = "", ""
	out, _ = renderDomain(arm)
	if !strings.Contains(out, "<os firmware='efi'>") || strings.Contains(out, "secure-boot") {
		t.Errorf("arm64 auto firmware:\n%s", out)
	}
}

func TestRenderDomainLiveResizeHeadroom(t *testing.T) {
	p := domainParams{Name: "tb-d1", DeviceID: "d1", MemoryMB: 1024, MaxMemoryMB: 4096, VCPUs: 2, MaxVCPUs: 8, CPUCap: 30, Machine: "q35", CPUMode: "host-passthrough",
		DiskPath: "/x.qcow2", DiskBus: "virtio", NetModel: "virtio", Video: "virtio", Network: "default", VNCListen: "127.0.0.1"}
	out, _ := renderDomain(p)
	for _, want := range []string{"<vcpu placement='static' current='2'>8</vcpu>", "<memory unit='MiB'>4096</memory>", "<currentMemory unit='MiB'>1024</currentMemory>", "cpu_cap='30'"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	ld, err := parseDomain(out)
	if err != nil {
		t.Fatal(err)
	}
	r := appliedFromDomain(ld)
	if r.Vcpus != 2 || r.RamMb != 1024 || r.CpuCapPercent != 30 {
		t.Fatalf("applied %v", r)
	}
}

func TestMetaFromDomain(t *testing.T) {
	live := `<domain><uuid>u-1</uuid><os firmware='efi'><type arch='x86_64' machine='pc-q35-10.0'>hvm</type>
<firmware><feature enabled='yes' name='secure-boot'/></firmware><loader secure='yes'>/usr/share/OVMF/OVMF_CODE_4M.secboot.fd</loader>
<nvram template='/usr/share/OVMF/OVMF_VARS_4M.ms.fd'>/var/lib/libvirt/qemu/nvram/tb-d1_VARS.fd</nvram></os>
<devices><disk type='file' device='disk'><target dev='sda' bus='sata'/></disk><interface type='network'><model type='e1000e'/></interface>
<video><model type='vga'/></video><tpm model='tpm-crb'><backend type='emulator' version='2.0'/></tpm></devices></domain>`
	ld, err := parseDomain(live)
	if err != nil {
		t.Fatal(err)
	}
	m := metaFromDomain(ld)
	if m.Firmware != fwSecureBoot || !m.TPM || m.Machine != "q35" || m.DiskBus != "sata" || m.NetModel != "e1000e" || m.Video != "vga" || ld.NVRAMPath() != "/var/lib/libvirt/qemu/nvram/tb-d1_VARS.fd" || ld.UUID != "u-1" {
		t.Fatalf("meta %+v nvram %q", m, ld.NVRAMPath())
	}
	if p := m.params(); p["firmware"] != "uefi-secureboot" || p["tpm"] != "2.0" || p["machine"] != "q35" {
		t.Fatalf("params %v", p)
	}
	var dp domainParams
	applyMeta(&dp, m)
	if !dp.EFI || !dp.SecureBoot || !dp.TPM || dp.DiskBus != "sata" || dp.Machine != "q35" {
		t.Fatalf("applyMeta %+v", dp)
	}
	m.VirtualSize = 10<<30 + 1
	if m.minStorageGB() != 11 {
		t.Fatal(m.minStorageGB())
	}
	if p, f := parseBacking(`<volume><backingStore><path>/pool/tb-base-x.img</path><format type='qcow2'/></backingStore></volume>`); p != "/pool/tb-base-x.img" || f != "qcow2" {
		t.Fatal(p, f)
	}
}

func TestCPUModeParam(t *testing.T) {
	d, err := New(driver.Env{}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if !contains(d.cfg.Families, "bsd") {
		t.Errorf("bsd not in default families %v", d.cfg.Families)
	}
	spec := &agentv1.DeviceSpec{DeviceId: "d1", Hostname: "h", Template: &agentv1.TemplateSpec{Family: "bsd", Params: map[string]string{}},
		Resources: &agentv1.Resources{Vcpus: 1, RamMb: 512}}
	host := &hostSetup{network: "default"}
	for _, c := range []struct{ param, want string }{
		{"", "<cpu mode='host-passthrough'/>"},
		{"host-model", "<cpu mode='host-model'/>"},
		{"qemu64", "<model fallback='allow'>qemu64</model>"},
	} {
		spec.Template.Params["cpu_mode"] = c.param
		out, err := renderDomain(d.domainParams(spec, host, "/x.qcow2", ""))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, c.want) {
			t.Errorf("cpu_mode %q: missing %q", c.param, c.want)
		}
	}
}
