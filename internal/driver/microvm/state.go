//go:build linux

package microvm

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Files of a device directory.
const (
	stateName = "state.json"
	diskName  = "disk.raw"
	seedName  = "seed.img"
	metaName  = "meta.json"
)

// Boot modes.
const (
	bootKernel   = "kernel"   // direct kernel boot (Firecracker, Cloud Hypervisor)
	bootFirmware = "firmware" // Cloud Hypervisor with CLOUDHV.fd / hypervisor-fw
)

// Seed formats.
const (
	seedISO    = "iso"    // ISO 9660 disk, label cidata (guest kernel needs iso9660)
	seedInject = "inject" // files in the guest's /var/lib/cloud/seed/nocloud, no seed disk
	seedNone   = "none"
)

// state is what the driver persists about a device (<dir>/state.json). The
// spec is not stored: the agent core hands it to every call.
type state struct {
	ID      string `json:"id"`
	Backend string `json:"backend"`
	Boot    string `json:"boot"`
	Root    string `json:"root"`
	Seed    string `json:"seed"`

	Slot  int    `json:"slot"`
	MAC   string `json:"mac"`
	Tap   string `json:"tap"`
	Host  string `json:"host"`
	Guest string `json:"guest"`

	VCPUs    int32  `json:"vcpus"`
	RAMMB    int64  `json:"ram_mb"`
	CPUCap   int32  `json:"cpu_cap_percent"`
	Hostname string `json:"hostname"`
	// Offline is the network policy last applied.
	Offline bool `json:"offline"`
}

// meta is stored next to a backup's disk: what the guest's seed was
// configured with, to decide whether the network config must be redone when
// the backup is restored into a device with a different address.
type meta struct {
	Backend string `json:"backend"`
	Boot    string `json:"boot"`
	Root    string `json:"root"`
	Seed    string `json:"seed"`
	Guest   string `json:"guest"`
	MAC     string `json:"mac"`
}

var errNoDevice = errors.New("microvm: no such device")

func (d *Driver) deviceDir(id string) string { return filepath.Join(d.cfg.StorageDir, id) }

func (d *Driver) load(id string) (*state, error) {
	b, err := os.ReadFile(filepath.Join(d.deviceDir(id), stateName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errNoDevice
	}
	if err != nil {
		return nil, err
	}
	st := &state{}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, err
	}
	return st, nil
}

// save writes the state atomically.
func (d *Driver) save(st *state) error {
	dir := d.deviceDir(st.ID)
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, stateName+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, stateName))
}

// loadAll returns the state of every complete device.
func (d *Driver) loadAll() []*state {
	ents, err := os.ReadDir(d.cfg.StorageDir)
	if err != nil {
		return nil
	}
	var out []*state
	for _, e := range ents {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if st, err := d.load(e.Name()); err == nil {
			out = append(out, st)
		}
	}
	return out
}

// diskSizes returns the allocated and the virtual size of a disk file.
func diskSizes(path string) (allocated, virtual int64) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, 0
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int64(st.Blocks) * 512, fi.Size()
	}
	return fi.Size(), fi.Size()
}
