package lxc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"google.golang.org/protobuf/proto"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

var (
	_ driver.ArtifactBackuper = (*Driver)(nil)
	_ driver.Resizer          = (*Driver)(nil)
	_ driver.ImageCapturer    = (*Driver)(nil)
)

// Backup artifacts of lxc devices are Incus instance backups: the backup's
// snapshot (tb-backup-<id>) is copied into a temporary instance, which is
// exported with "instance_only" and no compression (the artifact is zstd
// compressed as a whole; VM exports are gzip compressed, their raw disks
// would be written out at full size otherwise):
//
//	data/instance.tar   Incus backup tarball (backup/index.yaml, container/ or virtual-machine.img ...)
//	data/meta.json      {"type": "container" | "virtual-machine"}
//
// Imports create the instance from the tarball (POST /1.0/instances with the
// tarball as body), then give it the spec's identity, limits, NICs (new MAC
// addresses) and GPU. cloud-init's instance id travels with the backup
// (volatile.cloud-init.instance-id), so cloud-init does not provision the
// guest again.

const (
	exportFile = "instance.tar"
	metaFile   = "meta.json"
)

type lxcMeta struct {
	Type string `json:"type"`
}

// BackupArtifactsSupported implements driver.ArtifactBackuper.
func (d *Driver) BackupArtifactsSupported() bool { return true }

// ArtifactBackend implements driver.ArtifactBackuper: containers and VMs
// can't be restored into each other.
func (d *Driver) ArtifactBackend(spec *agentv1.DeviceSpec) string {
	if d.vm || spec.GetTemplate().GetParams()["lxc.type"] == "virtual-machine" {
		return "virtual-machine"
	}
	return "container"
}

func xferName(id string) string { return driver.DomainName(id) + "-xfer" }

// ExportBackup implements driver.ArtifactBackuper.
func (d *Driver) ExportBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, staging string, progress func(string)) (*driver.BackupExport, error) {
	iname := driver.DomainName(spec.DeviceId)
	tmp := xferName(spec.DeviceId)
	_ = d.deleteInstance(ctx, tmp)
	defer func() { _ = d.deleteInstance(context.WithoutCancel(ctx), tmp) }()
	progress("Copying snapshot")
	if err := d.copySnapshot(ctx, spec, iname, snapshotName(b.ID), tmp); err != nil {
		return nil, err
	}
	out := filepath.Join(staging, "data")
	if err := os.MkdirAll(out, 0o700); err != nil {
		return nil, err
	}
	if err := d.exportInstance(ctx, tmp, filepath.Join(out, exportFile), progress); err != nil {
		return nil, err
	}
	mb, _ := json.Marshal(lxcMeta{Type: d.ArtifactBackend(spec)})
	if err := os.WriteFile(filepath.Join(out, metaFile), mb, 0o600); err != nil {
		return nil, err
	}
	exp := &driver.BackupExport{Dir: out, Params: map[string]string{"type": d.ArtifactBackend(spec)}}
	if s := spec.GetResources().GetStorageGb(); s > 0 {
		exp.MinStorageGB = s
	}
	return exp, nil
}

// copySnapshot copies a snapshot of an instance into a new (stopped)
// instance tmp.
func (d *Driver) copySnapshot(ctx context.Context, spec *agentv1.DeviceSpec, iname, snap, tmp string) error {
	r, err := d.incus.do(ctx, http.MethodPost, "/1.0/instances", nil, map[string]any{
		"name": tmp, "type": d.ArtifactBackend(spec),
		"source": map[string]any{"type": "copy", "source": iname + "/" + snap, "instance_only": true},
	})
	if err != nil {
		if errors.Is(err, errNotFound) {
			return errors.New("lxc: the snapshot no longer exists")
		}
		return err
	}
	return d.incus.wait(ctx, r)
}

// exportInstance creates an Incus backup of an instance and downloads it.
func (d *Driver) exportInstance(ctx context.Context, iname, dst string, progress func(string)) error {
	progress("Exporting")
	base := "/1.0/instances/" + url.PathEscape(iname) + "/backups"
	compression := "none"
	if d.vm {
		// A VM's disk is a raw image that is mostly zeros: an uncompressed
		// export would need the full virtual size on disk.
		compression = "gzip"
	}
	r, err := d.incus.do(ctx, http.MethodPost, base, nil, map[string]any{
		"name": "tb-export", "instance_only": true, "optimized_storage": false, "compression_algorithm": compression,
	})
	if err != nil {
		return err
	}
	if err := d.incus.wait(ctx, r); err != nil {
		return err
	}
	defer func() {
		if r, err := d.incus.do(context.WithoutCancel(ctx), http.MethodDelete, base+"/tb-export", nil, nil); err == nil {
			_ = d.incus.wait(context.WithoutCancel(ctx), r)
		}
	}()
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = d.incus.download(ctx, base+"/tb-export/export", f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (d *Driver) deleteInstance(ctx context.Context, iname string) error {
	if inst, err := d.incus.get(ctx, iname); err == nil && !strings.EqualFold(inst.Status, "Stopped") {
		_ = d.incus.setState(ctx, iname, "stop", 0, true)
	}
	err := d.incus.delete(ctx, iname)
	if errors.Is(err, errNotFound) {
		return nil
	}
	return err
}

// ImportBackup implements driver.ArtifactBackuper. An existing instance is
// replaced by the imported one (keeping its local devices); Incus can't
// move snapshots between instances, so the device's local backups are
// lost by an artifact restore.
//
// The tarball is untrusted: its configuration (config keys, devices,
// profiles ...) is rebuilt from allowlists before Incus sees it (see
// sanitize.go) and the imported instance gets the spec's identity right
// away. The old instance is only renamed aside until the new one is in
// place; if anything fails the old one comes back and the imported one is
// deleted.
func (d *Driver) ImportBackup(ctx context.Context, spec *agentv1.DeviceSpec, dir string, info *agentv1.ArtifactInfo, progress func(string)) error {
	var meta lxcMeta
	if b, err := os.ReadFile(filepath.Join(dir, metaFile)); err == nil {
		_ = json.Unmarshal(b, &meta)
	}
	if meta.Type != "" && meta.Type != d.ArtifactBackend(spec) {
		return fmt.Errorf("lxc: the backup is a %s, the device a %s", meta.Type, d.ArtifactBackend(spec))
	}
	iname := driver.DomainName(spec.DeviceId)
	aside := asideName(spec.DeviceId)
	bg := context.WithoutCancel(ctx)
	if err := d.recoverAside(ctx, iname, aside); err != nil {
		return err
	}
	old, err := d.incus.get(ctx, iname)
	if err != nil && !errors.Is(err, errNotFound) {
		return err
	}
	body, err := d.buildCreate(withoutImage(spec))
	if err != nil {
		return err
	}
	safe := safeSpec{
		Type: d.ArtifactBackend(spec), Profiles: d.cfg.Profiles, Pool: d.cfg.StoragePool,
		Devices: map[string]map[string]string{"root": body.Devices["root"]},
	}
	progress("Checking backup")
	clean := filepath.Join(dir, exportFile+".clean")
	defer os.Remove(clean)
	facts, err := sanitizeFile(filepath.Join(dir, exportFile), clean, safe)
	if err != nil {
		return fmt.Errorf("lxc: %w", err)
	}
	tmp := xferName(spec.DeviceId)
	_ = d.deleteInstance(ctx, tmp)
	progress("Importing")
	if err := d.importInstance(ctx, tmp, clean); err != nil {
		_ = d.deleteInstance(bg, tmp)
		return err
	}
	if old != nil {
		progress("Powering off")
		if inst, err := d.incus.get(ctx, iname); err == nil && !strings.EqualFold(inst.Status, "Stopped") {
			_ = d.incus.setState(ctx, iname, "stop", 0, true)
		}
		if err := d.renameInstance(ctx, iname, aside); err != nil {
			_ = d.deleteInstance(bg, tmp)
			return fmt.Errorf("lxc: set the old instance aside: %w", err)
		}
	}
	// fail removes the imported instance and brings the old one back.
	fail := func(err error) error {
		_ = d.deleteInstance(bg, tmp)
		_ = d.deleteInstance(bg, iname)
		if old != nil {
			if rerr := d.renameInstance(bg, aside, iname); rerr != nil {
				return fmt.Errorf("%w (and the old instance could not be restored from %s: %v)", err, aside, rerr)
			}
		}
		return err
	}
	if err := d.renameInstance(ctx, tmp, iname); err != nil {
		_ = d.deleteInstance(bg, tmp)
		if old != nil {
			_ = d.renameInstance(bg, aside, iname)
		}
		return fmt.Errorf("lxc: rename imported instance: %w", err)
	}
	progress("Configuring")
	if err := d.adoptInstance(ctx, spec, iname, facts.PlainSeed); err != nil {
		return fail(err)
	}
	if old != nil {
		if err := d.deleteInstance(bg, aside); err != nil {
			d.log().Warn("cannot delete the replaced instance", "instance", aside, "err", err)
		}
	}
	return nil
}

// asideName is where the instance a restore replaces waits until the
// new one is in place.
func asideName(id string) string { return driver.DomainName(id) + "-old" }

// recoverAside finishes an interrupted import: if the replaced instance is
// still set aside, it either takes its name back (the import never
// completed) or is deleted (a new instance is in place).
func (d *Driver) recoverAside(ctx context.Context, iname, aside string) error {
	if _, err := d.incus.get(ctx, aside); err != nil {
		if errors.Is(err, errNotFound) {
			return nil
		}
		return err
	}
	if _, err := d.incus.get(ctx, iname); errors.Is(err, errNotFound) {
		return d.renameInstance(ctx, aside, iname)
	} else if err != nil {
		return err
	}
	return d.deleteInstance(ctx, aside)
}

// renameInstance renames a stopped instance.
func (d *Driver) renameInstance(ctx context.Context, from, to string) error {
	r, err := d.incus.do(ctx, http.MethodPost, "/1.0/instances/"+url.PathEscape(from), nil, map[string]any{"name": to})
	if err == nil {
		err = d.incus.wait(ctx, r)
	}
	return err
}

// sanitizeFile writes the sanitized copy of an Incus backup tarball.
func sanitizeFile(src, dst string, s safeSpec) (*importFacts, error) {
	in, err := os.Open(src)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	facts, err := sanitizeBackup(in, out, s)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(dst)
		return nil, err
	}
	return facts, nil
}

// importInstance creates an instance from an Incus backup tarball.
func (d *Driver) importInstance(ctx context.Context, iname, tarball string) error {
	f, err := os.Open(tarball)
	if err != nil {
		return err
	}
	defer f.Close()
	r, err := d.incus.upload(ctx, "/1.0/instances", f, map[string]string{"X-Incus-name": iname, "X-Incus-pool": d.cfg.StoragePool})
	if err != nil {
		return fmt.Errorf("lxc: import: %w", err)
	}
	return d.incus.wait(ctx, r)
}

// adoptInstance gives an imported instance the spec's identity and
// everything outside the guest: Tossbox keys, profiles, limits, root size,
// NICs per network policy (new MAC addresses) and GPU.
func (d *Driver) adoptInstance(ctx context.Context, spec *agentv1.DeviceSpec, iname string, plainSeed bool) error {
	inst, err := d.incus.get(ctx, iname)
	if err != nil {
		return err
	}
	body, err := d.buildCreate(withoutImage(spec))
	if err != nil {
		return err
	}
	cfg := map[string]string{}
	for k, v := range inst.Config {
		// Only the guest's identity is kept (same allowlist as the
		// sanitized import; secureboot is a property of the guest's boot
		// chain, not of the spec); new MAC addresses for the new device.
		if k != "cloud-init.user-data" && safeConfigValue(k, v) {
			cfg[k] = v
		}
	}
	for k, v := range body.Config {
		if k == "cloud-init.user-data" {
			continue // the guest is not provisioned again
		}
		cfg[k] = v
	}
	if policy, _ := driver.NetworkPolicy(spec); policy == driver.PolicyOffline {
		cfg[keyOffline] = "done"
	}
	if old, ok := inst.Config["cloud-init.user-data"]; ok {
		cfg["cloud-init.user-data"] = old
	}
	devices := body.Devices
	if plainSeed && d.vm {
		// A plain cloud image keeps its network config bound to the old
		// MAC address and has no agent to fix it: hand it a seed with a new
		// instance id, so cloud-init configures the guest again.
		if err := d.writeSeedID(spec, fmt.Sprintf("%s-r%d", spec.DeviceId, time.Now().Unix())); err != nil {
			return err
		}
		devices[seedDevice] = map[string]string{"type": "disk", "source": d.seedPath(spec.DeviceId)}
	}
	nics, err := d.nics(ctx, spec, true)
	if err != nil {
		return err
	}
	for n, dev := range nics {
		devices[n] = dev
	}
	if driver.WantsGPU(spec) {
		if d.env.GPU == nil || d.env.GPU.RenderNode() == "" {
			return errors.New("lxc: no GPU render node on this node")
		}
		devices["gpu0"] = map[string]string{"type": "gpu", "gputype": "physical"}
	}
	r, err := d.incus.do(ctx, http.MethodPut, "/1.0/instances/"+url.PathEscape(iname), nil, map[string]any{
		"config": cfg, "devices": devices, "profiles": d.cfg.Profiles, "ephemeral": false, "description": inst.Name,
	})
	if err != nil {
		return fmt.Errorf("lxc: configure imported instance: %w", err)
	}
	return d.incus.wait(ctx, r)
}

// withoutImage: buildCreate for an instance that already exists (the
// image url doesn't matter).
func withoutImage(spec *agentv1.DeviceSpec) *agentv1.DeviceSpec {
	s := proto.Clone(spec).(*agentv1.DeviceSpec)
	if s.Template == nil {
		s.Template = &agentv1.TemplateSpec{}
	}
	s.Template.Image = &agentv1.ImageSpec{Url: "incus:images:unused"}
	return s
}

// nics returns the instance NICs for the spec's network policy. final:
// offline devices go to the offline network right away (restored guests
// need no online first boot).
func (d *Driver) nics(ctx context.Context, spec *agentv1.DeviceSpec, final bool) (map[string]map[string]string, error) {
	policy, err := driver.NetworkPolicy(spec)
	if err != nil {
		return nil, err
	}
	isolate := d.cfg.IsolatePorts == nil || *d.cfg.IsolatePorts
	if !isolate && policy != driver.PolicyOffline {
		return nil, nil
	}
	var profiles []map[string]map[string]string
	for _, pn := range d.cfg.Profiles {
		devs, err := d.incus.profileDevices(ctx, pn)
		if err != nil {
			return nil, fmt.Errorf("profile %s: %w", pn, err)
		}
		profiles = append(profiles, devs)
	}
	if policy == driver.PolicyOffline && final {
		if err := d.incus.ensureOfflineNetwork(ctx, d.cfg.OfflineNetwork); err != nil {
			return nil, err
		}
		return offlineNICs(profiles, d.cfg.OfflineNetwork), nil
	}
	return isolatedNICs(profiles), nil
}

// ---------------------------------------------------------------- resize

// ResizeCapabilities implements driver.Resizer: Incus applies limits and
// the root disk size to running instances.
func (d *Driver) ResizeCapabilities() *agentv1.ResizeCapabilities {
	if d.vm {
		// VMs pick up new limits and a larger root disk on the next boot.
		return &agentv1.ResizeCapabilities{CpuRam: true, Disk: true}
	}
	return &agentv1.ResizeCapabilities{CpuRam: true, CpuRamLive: true, Disk: true, DiskLive: true}
}

// AppliedResources implements driver.Resizer.
func (d *Driver) AppliedResources(ctx context.Context, id string) (*agentv1.Resources, error) {
	inst, err := d.incus.get(ctx, driver.DomainName(id))
	if errors.Is(err, errNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return appliedFromInstance(inst, d.cores), nil
}

func appliedFromInstance(inst *instance, cores int) *agentv1.Resources {
	r := &agentv1.Resources{}
	if v, err := strconv.Atoi(inst.Config["limits.cpu"]); err == nil {
		r.Vcpus = int32(v)
	}
	r.RamMb = parseMiB(inst.Config["limits.memory"])
	if a := inst.Config["limits.cpu.allowance"]; strings.HasSuffix(a, "ms/100ms") && cores > 0 {
		if ms, err := strconv.Atoi(strings.TrimSuffix(a, "ms/100ms")); err == nil {
			r.CpuCapPercent = int32((ms + cores - 1) / cores)
		}
	}
	if root, ok := inst.Devices["root"]; ok {
		r.StorageGb = parseMiB(root["size"]) >> 10
	}
	return r
}

// parseMiB parses Incus sizes ("2048MiB", "10GiB", "1GB").
func parseMiB(s string) int64 {
	s = strings.TrimSpace(s)
	units := []struct {
		suffix string
		mib    float64
	}{{"TiB", 1 << 20}, {"GiB", 1 << 10}, {"MiB", 1}, {"KiB", 1.0 / 1024}, {"TB", 1e12 / (1 << 20)}, {"GB", 1e9 / (1 << 20)}, {"MB", 1e6 / (1 << 20)}, {"B", 1.0 / (1 << 20)}}
	for _, u := range units {
		if v, ok := strings.CutSuffix(s, u.suffix); ok {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return 0
			}
			return int64(f * u.mib)
		}
	}
	return 0
}

// Resize implements driver.Resizer (live or not, the same PATCH).
func (d *Driver) Resize(ctx context.Context, spec *agentv1.DeviceSpec, req driver.ResizeRequest) error {
	iname := driver.DomainName(spec.DeviceId)
	inst, err := d.incus.get(ctx, iname)
	if err != nil {
		return err
	}
	body, err := d.buildCreate(withoutImage(spec))
	if err != nil {
		return err
	}
	var cfg map[string]string
	var devices map[string]map[string]string
	if req.CPURAM {
		cfg = map[string]string{}
		for k, v := range inst.Config {
			if !strings.HasPrefix(k, "volatile.") {
				cfg[k] = v
			}
		}
		for _, k := range []string{"limits.cpu", "limits.memory", "limits.cpu.allowance"} {
			cfg[k] = body.Config[k] // "" removes a limit
		}
	}
	if req.Disk {
		devices = map[string]map[string]string{}
		for n, dev := range inst.Devices {
			devices[n] = dev
		}
		devices["root"] = body.Devices["root"]
	}
	return d.incus.patch(ctx, iname, cfg, devices)
}

// ---------------------------------------------------------------- images

func artifactAlias(id string) string { return "tb-artifact-" + id }

// ImageCaptureSupported implements driver.ImageCapturer.
func (d *Driver) ImageCaptureSupported() bool { return true }

// CaptureImage implements driver.ImageCapturer: Incus publishes the
// instance (or the backup's snapshot) as an image, which is exported as a
// unified tarball:
//
//	data/image.tar   Incus unified image tarball (metadata.yaml, rootfs/ or rootfs.img)
//
// The instance is published as it is; Incus gives instances created from
// the image a new cloud-init instance id, so cloud-init provisions them
// again. Offline generalization (machine-id, SSH host keys) is not done.
func (d *Driver) CaptureImage(ctx context.Context, spec *agentv1.DeviceSpec, c driver.ImageCapture, progress func(string)) (*driver.CapturedImage, error) {
	iname := driver.DomainName(spec.DeviceId)
	// Publish the instance itself when it is stopped, else a copy of the
	// backup's snapshot or of a fresh snapshot. (Publishing a snapshot
	// directly leaves a read-only mount of it behind on dir pools, which
	// blocks deleting the snapshot and the instance.)
	publish := iname
	snap := ""
	switch {
	case c.Backup != nil:
		snap = snapshotName(c.Backup.ID)
	default:
		inst, err := d.incus.get(ctx, iname)
		if err != nil {
			return nil, err
		}
		if strings.EqualFold(inst.Status, "Running") || strings.EqualFold(inst.Status, "Frozen") {
			snap = "tb-capture-" + c.ID
			progress("Taking snapshot")
			if err := d.snapshot(ctx, iname, snap); err != nil {
				return nil, err
			}
			defer func() {
				if r, err := d.incus.do(context.WithoutCancel(ctx), http.MethodDelete, "/1.0/instances/"+url.PathEscape(iname)+"/snapshots/"+url.PathEscape(snap), nil, nil); err == nil {
					_ = d.incus.wait(context.WithoutCancel(ctx), r)
				}
			}()
		}
	}
	if snap != "" {
		publish = xferName(spec.DeviceId)
		_ = d.deleteInstance(ctx, publish)
		defer func() { _ = d.deleteInstance(context.WithoutCancel(ctx), publish) }()
		progress("Copying snapshot")
		if err := d.copySnapshot(ctx, spec, iname, snap, publish); err != nil {
			return nil, err
		}
	}
	src := map[string]any{"type": "instance", "name": publish}
	progress("Publishing image")
	r, err := d.incus.do(ctx, http.MethodPost, "/1.0/images", nil, map[string]any{
		"source": src, "compression_algorithm": "none", "public": false,
		"properties": map[string]string{"description": "Tossbox capture " + c.ID},
	})
	if err != nil {
		return nil, err
	}
	fp, err := d.incus.waitFingerprint(ctx, r)
	if err != nil {
		return nil, err
	}
	defer func() {
		if r, err := d.incus.do(context.WithoutCancel(ctx), http.MethodDelete, "/1.0/images/"+url.PathEscape(fp), nil, nil); err == nil {
			_ = d.incus.wait(context.WithoutCancel(ctx), r)
		}
	}()
	out := filepath.Join(c.Staging, "image")
	if err := os.MkdirAll(out, 0o700); err != nil {
		return nil, err
	}
	progress("Exporting image")
	f, err := os.OpenFile(filepath.Join(out, "image.tar"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	err = d.incus.download(ctx, "/1.0/images/"+url.PathEscape(fp)+"/export", f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	img := &driver.CapturedImage{Path: out, Format: "tar", Backend: d.ArtifactBackend(spec), MinStorageGB: spec.GetResources().GetStorageGb(),
		Params: map[string]string{"type": d.ArtifactBackend(spec)}}
	if c.Generalize {
		img.Notes = "lxc: not generalized offline (new instances get a new cloud-init instance id; machine-id and SSH host keys are kept)"
	}
	return img, nil
}

func (d *Driver) snapshot(ctx context.Context, iname, snap string) error {
	r, err := d.incus.do(ctx, http.MethodPost, "/1.0/instances/"+url.PathEscape(iname)+"/snapshots", nil, map[string]any{"name": snap, "stateful": false})
	if err != nil {
		return err
	}
	return d.incus.wait(ctx, r)
}

// ensureArtifactImage imports an artifact: template image into the Incus
// image store once (alias tb-artifact-<id>).
func (d *Driver) ensureArtifactImage(ctx context.Context, img *agentv1.ImageSpec, report driver.Reporter) error {
	id := strings.TrimPrefix(img.GetUrl(), "artifact:")
	alias := artifactAlias(id)
	if _, err := d.incus.do(ctx, http.MethodGet, "/1.0/images/aliases/"+url.PathEscape(alias), nil, nil); err == nil {
		return nil
	} else if !errors.Is(err, errNotFound) {
		return err
	}
	if d.env.Images == nil {
		return errors.New("lxc: no image cache for artifact images")
	}
	report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Downloading image")
	dir, err := d.env.Images.Fetch(ctx, img, func(done, total int64) {
		if total > 0 {
			report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, fmt.Sprintf("Downloading image (%d%%)", done*100/total))
		}
	})
	if err != nil {
		return err
	}
	f, err := os.Open(filepath.Join(dir, "image.tar"))
	if err != nil {
		return fmt.Errorf("lxc: artifact %s is not an lxc image: %w", id, err)
	}
	defer f.Close()
	report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Importing image")
	r, err := d.incus.upload(ctx, "/1.0/images", f, nil)
	if err != nil {
		return fmt.Errorf("lxc: import image: %w", err)
	}
	fp, err := d.incus.waitFingerprint(ctx, r)
	if err != nil {
		return err
	}
	_, err = d.incus.do(ctx, http.MethodPost, "/1.0/images/aliases", nil, map[string]any{"name": alias, "target": fp, "description": "Tossbox artifact " + id})
	return err
}
