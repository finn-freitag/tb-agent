package proxmox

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

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"

	"github.com/finn-freitag/tb-agent/internal/driver"
)

// Backups are vzdump archives in backup_storage (snapshot mode: the VM
// keeps running, QEMU writes a consistent point-in-time image; with the
// guest agent, filesystems are frozen briefly). They stay on the PVE
// storage; b.Dir only holds a small reference file.
//
// Backup artifacts and image captures are not offered: the PVE API has no
// way to download a vzdump archive or a VM disk, nor to upload a backup
// archive, so nothing self-contained can leave or enter the node through
// the API.
var _ driver.Backuper = (*Driver)(nil)

const backupRefFile = "proxmox-backup.json"

type backupRef struct {
	Node    string `json:"node"`
	Storage string `json:"storage"`
	VolID   string `json:"volid"`
	VMID    int    `json:"vmid"`
}

// BackupsSupported implements driver.Backuper.
func (d *Driver) BackupsSupported() bool { return d.cfg.BackupStorage != "" }

type backupVolume struct {
	VolID string `json:"volid"`
	Size  int64  `json:"size"`
	CTime int64  `json:"ctime"`
}

// backupVolumes: GET /nodes/{node}/storage/{storage}/content?content=backup&vmid=N.
func (d *Driver) backupVolumes(ctx context.Context, node string, vmid int) ([]backupVolume, error) {
	var list []backupVolume
	err := d.api.do(ctx, http.MethodGet, "/nodes/"+url.PathEscape(node)+"/storage/"+url.PathEscape(d.cfg.BackupStorage)+"/content",
		url.Values{"content": {"backup"}, "vmid": {strconv.Itoa(vmid)}}, &list)
	return list, err
}

// CreateBackup implements driver.Backuper: POST /nodes/{node}/vzdump.
func (d *Driver) CreateBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(msg string)) (int64, error) {
	if !d.BackupsSupported() {
		return 0, errors.New("proxmox: backups need drivers.proxmox.backup_storage")
	}
	vm, err := d.find(ctx, spec.DeviceId, true)
	if err != nil {
		return 0, err
	}
	if vm == nil {
		return 0, errors.New("proxmox: VM not found")
	}
	before, err := d.backupVolumes(ctx, vm.Node, vm.VMID)
	if err != nil {
		return 0, err
	}
	seen := map[string]bool{}
	for _, v := range before {
		seen[v.VolID] = true
	}
	progress("Backing up with vzdump")
	f := url.Values{"vmid": {strconv.Itoa(vm.VMID)}, "mode": {"snapshot"}, "storage": {d.cfg.BackupStorage}, "compress": {"zstd"},
		"remove": {"0"}, "notes-template": {"tossbox " + spec.DeviceId + " backup " + b.ID}}
	var upid string
	if err := d.api.do(ctx, http.MethodPost, "/nodes/"+url.PathEscape(vm.Node)+"/vzdump", f, &upid); err != nil {
		return 0, fmt.Errorf("proxmox: vzdump: %w", err)
	}
	if err := d.api.waitTask(ctx, vm.Node, upid, nil); err != nil {
		return 0, err
	}
	after, err := d.backupVolumes(ctx, vm.Node, vm.VMID)
	if err != nil {
		return 0, err
	}
	var vol *backupVolume
	for i := range after {
		if !seen[after[i].VolID] && (vol == nil || after[i].CTime > vol.CTime) {
			vol = &after[i]
		}
	}
	if vol == nil {
		return 0, errors.New("proxmox: vzdump finished but no new archive was found")
	}
	ref, _ := json.Marshal(backupRef{Node: vm.Node, Storage: d.cfg.BackupStorage, VolID: vol.VolID, VMID: vm.VMID})
	if err := os.WriteFile(filepath.Join(b.Dir, backupRefFile), ref, 0o600); err != nil {
		_ = d.deleteVolume(context.WithoutCancel(ctx), vm.Node, d.cfg.BackupStorage, vol.VolID)
		return 0, err
	}
	return vol.Size, nil
}

func readRef(b driver.Backup) (*backupRef, error) {
	raw, err := os.ReadFile(filepath.Join(b.Dir, backupRefFile))
	if err != nil {
		return nil, err
	}
	var r backupRef
	if err := json.Unmarshal(raw, &r); err != nil || r.VolID == "" || r.Node == "" {
		return nil, fmt.Errorf("proxmox: invalid backup reference in %s", b.Dir)
	}
	return &r, nil
}

// RestoreBackup implements driver.Backuper: the VM is powered off and
// overwritten from the archive (POST /nodes/{node}/qemu with archive and
// force=1, i.e. qmrestore --force). Name, tags, firewall and disks come
// back as they were at backup time.
func (d *Driver) RestoreBackup(ctx context.Context, spec *agentv1.DeviceSpec, b driver.Backup, progress func(msg string)) error {
	ref, err := readRef(b)
	if err != nil {
		return err
	}
	vm, err := d.find(ctx, spec.DeviceId, true)
	if err != nil {
		return err
	}
	if vm == nil {
		return errors.New("proxmox: VM not found (backups only restore into the existing device)")
	}
	if vm.VMID != ref.VMID {
		return fmt.Errorf("proxmox: backup belongs to VMID %d, device is VMID %d", ref.VMID, vm.VMID)
	}
	if st, err := d.vmStatus(ctx, vm); err == nil && st.Status != "stopped" {
		progress("Powering off")
		if err := d.stop(ctx, vm); err != nil {
			return err
		}
	}
	progress("Restoring with qmrestore")
	f := url.Values{"vmid": {strconv.Itoa(vm.VMID)}, "archive": {ref.VolID}, "force": {"1"}, "storage": {d.cfg.Storage}, "unique": {"0"}}
	if d.cfg.Pool != "" {
		f.Set("pool", d.cfg.Pool)
	}
	err = d.task(ctx, vm.Node, http.MethodPost, "/nodes/"+url.PathEscape(vm.Node)+"/qemu", f)
	d.invalidate()
	if err != nil {
		return fmt.Errorf("proxmox: restore: %w", err)
	}
	return nil
}

// DeleteBackup implements driver.Backuper.
func (d *Driver) DeleteBackup(ctx context.Context, deviceID string, b driver.Backup) error {
	ref, err := readRef(b)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return d.deleteVolume(ctx, ref.Node, ref.Storage, ref.VolID)
}
