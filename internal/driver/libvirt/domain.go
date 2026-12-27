package libvirt

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"strings"
	"text/template"
)

// metadataNS identifies Tossbox-owned domains.
const metadataNS = "https://github.com/finn-freitag/tossbox/xmlns/device/v1"

type domainParams struct {
	Name, Title, DeviceID, Hostname, TemplateID, Family string
	// Arch is the libvirt guest arch: "x86_64" (default) or "aarch64".
	Arch     string
	MemoryMB int64
	// MaxMemoryMB > MemoryMB leaves balloon headroom for live RAM changes
	// (the guest sees MaxMemoryMB, the balloon holds back the rest).
	MaxMemoryMB int64
	VCPUs       int32
	// MaxVCPUs > VCPUs allows hotplugging vCPUs up to MaxVCPUs.
	MaxVCPUs    int32
	GlobalQuota int64 // µs per 100ms period, 0 = no cap
	// CPUCap is the requested cpu_cap_percent (kept in the metadata).
	CPUCap            int32
	Machine, CPUMode  string
	DiskPath, ISOPath string
	// BasePath/BaseFormat: the one backing file of the disk (an overlay on
	// the template image); empty for a self-contained disk.
	BasePath, BaseFormat     string
	DiskBus, NetModel, Video string
	Network, Bridge          string
	IsolatePorts             bool
	// MAC of the internal NIC ("" = libvirt picks one).
	MAC string
	// PublicMAC / PublicTap: the NIC for public addresses ("" = none).
	PublicMAC, PublicTap string
	// NetCfg / Net: see deviceMeta.
	NetCfg, Net string
	// EFI boots non-Windows guests with UEFI (secure boot off).
	EFI bool
	// VirGL: paravirtual 3D on the host GPU (egl-headless + virtio-gpu-gl).
	VirGL      bool
	RenderNode string
	// HostdevPCI passes a PCI device (an SR-IOV GPU virtual function) through.
	HostdevPCI             string
	VNCListen, VNCPassword string
	Windows                bool
	SecureBoot, TPM        bool
	Loader, NVRAMTemplate  string
}

// ARM reports whether the guest is aarch64 (machine "virt": UEFI only, no
// PS/2, no ISA timers, no VGA/QXL, no SATA, GIC instead of APIC).
func (p domainParams) ARM() bool { return p.Arch == "aarch64" }

// UEFI: the guest boots with UEFI firmware.
func (p domainParams) UEFI() bool { return p.Windows || p.EFI || p.ARM() }

// VideoModel is the video device; ARM guests only have virtio-gpu.
func (p domainParams) VideoModel() string {
	if p.ARM() {
		switch p.Video {
		case "vga", "qxl", "cirrus", "bochs", "":
			return "virtio"
		}
	}
	return p.Video
}

// Bus maps the disk bus; there is no SATA on the ARM "virt" machine.
func (p domainParams) Bus() string {
	if p.ARM() && (p.DiskBus == "sata" || p.DiskBus == "ide") {
		return "scsi"
	}
	return p.DiskBus
}

// CPUModel is the named QEMU CPU model when CPUMode is none of libvirt's
// generic modes (e.g. "qemu64"), "" otherwise.
func (p domainParams) CPUModel() string {
	switch p.CPUMode {
	case "", "host-passthrough", "host-model", "maximum":
		return ""
	}
	return p.CPUMode
}

func (p domainParams) CurrentVCPUs() int32 { return p.VCPUs }
func (p domainParams) VCPUMax() int32      { return max(p.MaxVCPUs, p.VCPUs) }
func (p domainParams) MemoryMax() int64    { return max(p.MaxMemoryMB, p.MemoryMB) }

func x(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return strings.ReplaceAll(b.String(), "'", "&apos;")
}

var domainTmpl = template.Must(template.New("domain").Funcs(template.FuncMap{"x": x, "publicNIC": publicNICXML}).Parse(`<domain type='kvm'>
  <name>{{x .Name}}</name>
  <title>{{x .Title}}</title>
  <description>Tossbox device {{x .DeviceID}} ({{x .TemplateID}})</description>
  <metadata>
    <tossbox:device xmlns:tossbox='` + metadataNS + `' id='{{x .DeviceID}}' hostname='{{x .Hostname}}' template='{{x .TemplateID}}' family='{{x .Family}}' cpu_cap='{{.CPUCap}}' netcfg='{{x .NetCfg}}' net='{{x .Net}}'/>
  </metadata>
  <memory unit='MiB'>{{.MemoryMax}}</memory>
  <currentMemory unit='MiB'>{{.MemoryMB}}</currentMemory>
{{- if gt .VCPUMax .CurrentVCPUs}}
  <vcpu placement='static' current='{{.CurrentVCPUs}}'>{{.VCPUMax}}</vcpu>
{{- else}}
  <vcpu placement='static'>{{.VCPUs}}</vcpu>
{{- end}}
{{- if gt .GlobalQuota 0}}
  <cputune>
    <global_period>100000</global_period>
    <global_quota>{{.GlobalQuota}}</global_quota>
  </cputune>
{{- end}}
{{- if and .UEFI .Loader}}
  <os>
    <type arch='{{x .Arch}}' machine='{{x .Machine}}'>hvm</type>
    <loader readonly='yes' secure='{{if .SecureBoot}}yes{{else}}no{{end}}' type='pflash'>{{x .Loader}}</loader>
{{- if .NVRAMTemplate}}
    <nvram template='{{x .NVRAMTemplate}}'/>
{{- end}}
    <boot dev='hd'/>
  </os>
{{- else if and .UEFI .ARM}}
  <os firmware='efi'>
    <type arch='{{x .Arch}}' machine='{{x .Machine}}'>hvm</type>
    <boot dev='hd'/>
  </os>
{{- else if .UEFI}}
  <os firmware='efi'>
    <type arch='{{x .Arch}}' machine='{{x .Machine}}'>hvm</type>
{{- if .SecureBoot}}
    <firmware>
      <feature enabled='yes' name='secure-boot'/>
      <feature enabled='yes' name='enrolled-keys'/>
    </firmware>
    <loader secure='yes'/>
{{- else}}
    <firmware>
      <feature enabled='no' name='secure-boot'/>
    </firmware>
    <loader type='pflash'/>
{{- end}}
    <boot dev='hd'/>
  </os>
{{- else}}
  <os>
    <type arch='{{x .Arch}}' machine='{{x .Machine}}'>hvm</type>
    <boot dev='hd'/>
  </os>
{{- end}}
  <features>
    <acpi/>
{{- if .ARM}}
    <gic version='host'/>
{{- else}}
    <apic/>
{{- if .Windows}}
    <hyperv mode='custom'>
      <relaxed state='on'/>
      <vapic state='on'/>
      <spinlocks state='on' retries='8191'/>
      <vpindex state='on'/>
      <synic state='on'/>
      <stimer state='on'/>
    </hyperv>
{{- end}}
{{- if .SecureBoot}}
    <smm state='on'/>
{{- end}}
{{- end}}
  </features>
{{- if and .Windows (not .ARM)}}
  <clock offset='localtime'>
    <timer name='rtc' tickpolicy='catchup'/>
    <timer name='pit' tickpolicy='delay'/>
    <timer name='hpet' present='no'/>
    <timer name='hypervclock' present='yes'/>
  </clock>
{{- else if .Windows}}
  <clock offset='localtime'/>
{{- else}}
  <clock offset='utc'/>
{{- end}}
{{- if .CPUModel}}
  <cpu mode='custom' match='exact' check='none'>
    <model fallback='allow'>{{x .CPUModel}}</model>
  </cpu>
{{- else}}
  <cpu mode='{{x .CPUMode}}'/>
{{- end}}
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>restart</on_reboot>
  <on_crash>destroy</on_crash>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2' discard='unmap'/>
      <source file='{{x .DiskPath}}'/>
{{- if .BasePath}}
      <backingStore type='file'>
        <format type='{{x .BaseFormat}}'/>
        <source file='{{x .BasePath}}'/>
        <backingStore/>
      </backingStore>
{{- else}}
      <backingStore/>
{{- end}}
      <target dev='{{if eq .Bus "virtio"}}vda{{else}}sda{{end}}' bus='{{x .Bus}}'/>
    </disk>
{{- if .ISOPath}}
    <disk type='file' device='cdrom'>
      <driver name='qemu' type='raw'/>
      <source file='{{x .ISOPath}}'/>
      <target dev='sdz' bus='{{if .ARM}}scsi{{else}}sata{{end}}'/>
      <readonly/>
    </disk>
{{- end}}
{{- if .ARM}}
    <controller type='scsi' model='virtio-scsi'/>
    <controller type='usb' model='qemu-xhci'/>
{{- end}}
{{- if .Bridge}}
    <interface type='bridge'>
      <source bridge='{{x .Bridge}}'/>
      {{- if .MAC}}
      <mac address='{{x .MAC}}'/>
      {{- end}}
      <model type='{{x .NetModel}}'/>
      {{- if .IsolatePorts}}
      <port isolated='yes'/>
      {{- end}}
    </interface>
{{- else}}
    <interface type='network'>
      <source network='{{x .Network}}'/>
      {{- if .MAC}}
      <mac address='{{x .MAC}}'/>
      {{- end}}
      <model type='{{x .NetModel}}'/>
      {{- if .IsolatePorts}}
      <port isolated='yes'/>
      {{- end}}
    </interface>
{{- end}}
{{- if .PublicTap}}
    {{publicNIC .PublicTap .PublicMAC .NetModel}}
{{- end}}
    <serial type='pty'>
      <target port='0'/>
    </serial>
    <console type='pty'>
      <target type='serial' port='0'/>
    </console>
    <channel type='unix'>
      <target type='virtio' name='org.qemu.guest_agent.0'/>
    </channel>
    <input type='tablet' bus='usb'/>
{{- if .ARM}}
    <input type='keyboard' bus='usb'/>
{{- end}}
    <graphics type='vnc' autoport='yes' listen='{{x .VNCListen}}' passwd='{{x .VNCPassword}}'>
      <listen type='address' address='{{x .VNCListen}}'/>
    </graphics>
{{- if .VirGL}}
    <graphics type='egl-headless'>
      <gl rendernode='{{x .RenderNode}}'/>
    </graphics>
    <video>
      <model type='virtio' heads='1' primary='yes'>
        <acceleration accel3d='yes'/>
      </model>
    </video>
{{- else}}
    <video>
      <model type='{{x .VideoModel}}'/>
    </video>
{{- end}}
{{- if .HostdevPCI}}
    <hostdev mode='subsystem' type='pci' managed='yes'>
      <source>
        <address domain='0x{{slice .HostdevPCI 0 4}}' bus='0x{{slice .HostdevPCI 5 7}}' slot='0x{{slice .HostdevPCI 8 10}}' function='0x{{slice .HostdevPCI 11 12}}'/>
      </source>
    </hostdev>
{{- end}}
{{- if .TPM}}
    <tpm model='{{if .ARM}}tpm-tis{{else}}tpm-crb{{end}}'>
      <backend type='emulator' version='2.0'/>
    </tpm>
{{- end}}
    <rng model='virtio'>
      <backend model='random'>/dev/urandom</backend>
    </rng>
    <memballoon model='virtio'/>
  </devices>
</domain>
`))

func renderDomain(p domainParams) (string, error) {
	if p.Arch == "" {
		p.Arch = "x86_64"
	}
	var b bytes.Buffer
	if err := domainTmpl.Execute(&b, p); err != nil {
		return "", err
	}
	return b.String(), nil
}

// deviceMeta is the <tossbox:device> metadata element.
type deviceMeta struct {
	ID       string `xml:"id,attr"`
	Hostname string `xml:"hostname,attr"`
	Template string `xml:"template,attr"`
	Family   string `xml:"family,attr"`
	CPUCap   int32  `xml:"cpu_cap,attr"`
	// NetCfg says how the guest's network is configured: "seed" (cloud-init
	// applies the seed's network-config on every boot), "manual" (the agent
	// can't) or "" (a device of an older agent).
	NetCfg string `xml:"netcfg,attr"`
	// Net identifies the public network configuration the guest has from its
	// last start on ("" = none).
	Net string `xml:"net,attr"`
}

// element renders the metadata for DomainSetMetadata.
func (m *deviceMeta) element() string {
	return fmt.Sprintf(`<device id='%s' hostname='%s' template='%s' family='%s' cpu_cap='%d' netcfg='%s' net='%s'/>`,
		x(m.ID), x(m.Hostname), x(m.Template), x(m.Family), m.CPUCap, x(m.NetCfg), x(m.Net))
}

// liveDomain is the subset of the domain XML we read back.
type liveDomain struct {
	UUID     string `xml:"uuid"`
	Metadata struct {
		Device *deviceMeta `xml:"https://github.com/finn-freitag/tossbox/xmlns/device/v1 device"`
	} `xml:"metadata"`
	Memory struct {
		Unit  string `xml:"unit,attr"`
		Value int64  `xml:",chardata"`
	} `xml:"memory"`
	CurrentMemory struct {
		Unit  string `xml:"unit,attr"`
		Value int64  `xml:",chardata"`
	} `xml:"currentMemory"`
	VCPU struct {
		Current int32 `xml:"current,attr"`
		Value   int32 `xml:",chardata"`
	} `xml:"vcpu"`
	OS struct {
		Firmware string `xml:"firmware,attr"`
		Type     struct {
			Arch    string `xml:"arch,attr"`
			Machine string `xml:"machine,attr"`
		} `xml:"type"`
		Loader struct {
			Secure string `xml:"secure,attr"`
			Path   string `xml:",chardata"`
		} `xml:"loader"`
		NVRAM struct {
			Template string `xml:"template,attr"`
			Path     string `xml:",chardata"`
			Source   struct {
				File string `xml:"file,attr"`
			} `xml:"source"`
		} `xml:"nvram"`
		FirmwareFeatures []struct {
			Name    string `xml:"name,attr"`
			Enabled string `xml:"enabled,attr"`
		} `xml:"firmware>feature"`
	} `xml:"os"`
	Devices struct {
		Disks []struct {
			Device string `xml:"device,attr"`
			Source struct {
				File string `xml:"file,attr"`
			} `xml:"source"`
			Target struct {
				Dev string `xml:"dev,attr"`
				Bus string `xml:"bus,attr"`
			} `xml:"target"`
		} `xml:"disk"`
		TPMs []struct {
			Model   string `xml:"model,attr"`
			Backend struct {
				Type    string `xml:"type,attr"`
				Version string `xml:"version,attr"`
			} `xml:"backend"`
		} `xml:"tpm"`
		Video []struct {
			Model struct {
				Type string `xml:"type,attr"`
			} `xml:"model"`
		} `xml:"video"`
		Graphics []struct {
			Type string `xml:"type,attr"`
			Port int    `xml:"port,attr"`
		} `xml:"graphics"`
		Interfaces []struct {
			MAC struct {
				Address string `xml:"address,attr"`
			} `xml:"mac"`
			Model struct {
				Type string `xml:"type,attr"`
			} `xml:"model"`
			Target struct {
				Dev string `xml:"dev,attr"`
			} `xml:"target"`
		} `xml:"interface"`
	} `xml:"devices"`
}

func parseDomain(s string) (*liveDomain, error) {
	var d liveDomain
	if err := xml.Unmarshal([]byte(s), &d); err != nil {
		return nil, fmt.Errorf("libvirt: parse domain xml: %w", err)
	}
	return &d, nil
}

func volumeXML(name string, capacity uint64, format, backingPath, backingFormat string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<volume><name>%s</name><capacity unit='bytes'>%d</capacity>", x(name), capacity)
	fmt.Fprintf(&b, "<target><format type='%s'/></target>", x(format))
	if backingPath != "" {
		fmt.Fprintf(&b, "<backingStore><path>%s</path><format type='%s'/></backingStore>", x(backingPath), x(backingFormat))
	}
	b.WriteString("</volume>")
	return b.String()
}

// mib converts a libvirt memory value to MiB.
func mib(unit string, v int64) int64 {
	switch strings.ToLower(unit) {
	case "b", "bytes":
		return v >> 20
	case "mib", "m":
		return v
	case "gib", "g":
		return v << 10
	default: // KiB is libvirt's default
		return v >> 10
	}
}

// NVRAMPath returns the domain's UEFI variable store ("" if none).
func (d *liveDomain) NVRAMPath() string {
	if p := strings.TrimSpace(d.OS.NVRAM.Path); p != "" {
		return p
	}
	return d.OS.NVRAM.Source.File
}

// SecureBoot reports whether secure boot is enabled.
func (d *liveDomain) SecureBoot() bool {
	for _, f := range d.OS.FirmwareFeatures {
		if f.Name == "secure-boot" {
			return f.Enabled == "yes"
		}
	}
	return d.OS.Loader.Secure == "yes"
}

// UEFI reports whether the domain boots with UEFI firmware.
func (d *liveDomain) UEFI() bool {
	return d.OS.Firmware == "efi" || strings.TrimSpace(d.OS.Loader.Path) != "" || d.NVRAMPath() != ""
}

// DiskBus returns the bus of the main disk.
func (d *liveDomain) DiskBus() string {
	for _, dk := range d.Devices.Disks {
		if dk.Device == "disk" || dk.Device == "" {
			return dk.Target.Bus
		}
	}
	return ""
}

func xmlUnmarshal(s string, v any) error { return xml.Unmarshal([]byte(s), v) }
