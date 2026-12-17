package lxc

// The "incus-vm" driver: the lxc driver's Incus client and device logic with
// every device being an Incus virtual machine (type=virtual-machine, QEMU/KVM
// run by Incus). Differences to containers:
//
//   - images: Incus image servers (incus:<remote>:<alias>, VM variants such
//     as images:debian/13/cloud), artifact:<id> and plain cloud images from
//     an https URL (imported once into the Incus image store, booted with a
//     NoCloud seed ISO)
//   - UEFI boot with Secure Boot, which templates may turn off
//   - resizing needs a restart, no GPU, no VNC (Incus offers its VGA console
//     only as SPICE)

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/finn-freitag/tb-agent/internal/cloudinit"
	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/hostinfo"
	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"gopkg.in/yaml.v3"
)

// seedDevice is the name of the disk device that carries the NoCloud seed.
const seedDevice = "tb-seed"

func init() {
	driver.Register(nameVM, func(env driver.Env, node *yaml.Node) (driver.Driver, error) {
		var cfg Config
		if err := driver.DecodeConfig(node, &cfg); err != nil {
			return nil, fmt.Errorf("incus-vm config: %w", err)
		}
		return NewVM(env, cfg), nil
	})
}

// NewVM creates the incus-vm driver.
func NewVM(env driver.Env, cfg Config) *Driver {
	d := New(env, cfg)
	d.vm = true
	return d
}

func isHTTPImage(u string) bool {
	return strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")
}

// importedAlias is the image alias of an https image in the Incus image store.
func importedAlias(img *agentv1.ImageSpec) string {
	h := sha256.Sum256([]byte(img.GetUrl() + "\x00" + img.GetSha256()))
	return "tb-img-" + hex.EncodeToString(h[:8])
}

// vmConfig applies the VM specific template params to the instance config:
// incus_vm.secureboot=false (images whose kernel isn't signed, e.g. Alpine
// or Arch) and incus_vm.config.<key>=<value> for any other Incus key
// (restricted to limits.*, security.* and boot.* keys).
func vmConfig(params, cfg map[string]string) {
	if v := params["incus_vm.secureboot"]; v == "false" || v == "true" {
		cfg["security.secureboot"] = v
	}
	for k, v := range params {
		key, ok := strings.CutPrefix(k, "incus_vm.config.")
		if !ok {
			continue
		}
		if strings.HasPrefix(key, "limits.") || strings.HasPrefix(key, "security.") || strings.HasPrefix(key, "boot.") {
			cfg[key] = v
		}
	}
}

func (d *Driver) seedPath(deviceID string) string {
	return filepath.Join(d.env.DataDir, driver.DomainName(deviceID)+"-cidata.iso")
}

// writeSeed builds the NoCloud seed ISO of a device that boots a plain
// cloud image.
func (d *Driver) writeSeed(spec *agentv1.DeviceSpec) error {
	return d.writeSeedID(spec, spec.DeviceId)
}

// writeSeedID is writeSeed with an explicit cloud-init instance id.
func (d *Driver) writeSeedID(spec *agentv1.DeviceSpec, instanceID string) error {
	params := spec.GetTemplate().GetParams()
	user, password := credentials(spec)
	seed, err := cloudinit.Linux(cloudinit.Params{
		InstanceID: instanceID, Hostname: spec.GetHostname(), User: user, Password: password,
		SSHKeys:      spec.GetSshAuthorizedKeys(),
		Packages:     strings.Fields(strings.ReplaceAll(cmpOr(cmpOr(params["incus_vm.packages"], params["lxc.packages"]), "openssh-server"), ",", " ")),
		NoGuestAgent: true,
	}.WithTemplate(params))
	if err != nil {
		return err
	}
	iso, err := seed.ISO()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(d.env.DataDir, 0o755); err != nil {
		return err
	}
	// The Incus daemon (root, other user) reads the file.
	return os.WriteFile(d.seedPath(spec.DeviceId), iso, 0o644)
}

func (d *Driver) removeSeed(deviceID string) {
	if d.vm && d.env.DataDir != "" {
		_ = os.Remove(d.seedPath(deviceID))
	}
}

// incusArch maps the host architecture to the name Incus uses.
func incusArch() string {
	if a := hostinfo.Arch(); a == "arm64" {
		return "aarch64"
	} else {
		return a
	}
}

// imageMetadata builds the metadata tarball of an imported VM image.
func imageMetadata(tplID string, now time.Time) ([]byte, error) {
	meta, err := yaml.Marshal(map[string]any{
		"architecture":  incusArch(),
		"creation_date": now.Unix(),
		"properties": map[string]string{
			"description": "Tossbox image " + tplID,
			"os":          "tossbox",
			"release":     tplID,
			// Generic cloud images ship signed shims for the vendor keys only.
			"requirements.secureboot": "false",
		},
	})
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "metadata.yaml", Mode: 0o644, Size: int64(len(meta)), ModTime: now}); err != nil {
		return nil, err
	}
	if _, err := tw.Write(meta); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ensureImportedImage fetches an https qcow2 image and imports it into the
// Incus image store once (alias tb-img-<hash of url and checksum>).
func (d *Driver) ensureImportedImage(ctx context.Context, spec *agentv1.DeviceSpec, report driver.Reporter) error {
	img := spec.GetTemplate().GetImage()
	alias := importedAlias(img)
	d.importMu.Lock()
	defer d.importMu.Unlock()
	if _, err := d.incus.do(ctx, http.MethodGet, "/1.0/images/aliases/"+url.PathEscape(alias), nil, nil); err == nil {
		return nil
	} else if !errors.Is(err, errNotFound) {
		return err
	}
	if d.env.Images == nil {
		return errors.New("incus-vm: no image cache")
	}
	report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Downloading image")
	path, err := d.env.Images.Fetch(ctx, img, func(done, total int64) {
		if total > 0 {
			report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, fmt.Sprintf("Downloading image (%d%%)", done*100/total))
		}
	})
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || st.IsDir() {
		return fmt.Errorf("incus-vm: image %s is not a disk image file", img.GetUrl())
	}
	meta, err := imageMetadata(spec.GetTemplate().GetId(), time.Now())
	if err != nil {
		return err
	}
	report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Importing image")
	r, err := d.incus.uploadMultipart(ctx, "/1.0/images", meta, f)
	if err != nil {
		return fmt.Errorf("incus-vm: import image: %w", err)
	}
	fp, err := d.incus.waitFingerprint(ctx, r)
	if err != nil {
		return err
	}
	_, err = d.incus.do(ctx, http.MethodPost, "/1.0/images/aliases", nil, map[string]any{"name": alias, "target": fp, "description": "Tossbox image " + img.GetUrl()})
	return err
}

// leaseIP finds the address of a VM without incus-agent from the DHCP
// leases of its managed network (matched by MAC address).
func (d *Driver) leaseIP(ctx context.Context, iname string) string {
	inst, err := d.incus.get(ctx, iname)
	if err != nil {
		return ""
	}
	for dev, cfg := range inst.ExpandedDevices {
		if cfg["type"] != "nic" || cfg["network"] == "" {
			continue
		}
		mac := strings.ToLower(inst.Config["volatile."+dev+".hwaddr"])
		if mac == "" {
			continue
		}
		ls, err := d.incus.leases(ctx, cfg["network"])
		if err != nil {
			continue
		}
		for _, l := range ls {
			if strings.ToLower(l.Hwaddr) == mac && strings.Contains(l.Address, ".") {
				return l.Address
			}
		}
	}
	return ""
}
