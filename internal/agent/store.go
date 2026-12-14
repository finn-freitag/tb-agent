package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

// storedDevice is the persisted desired state of one device.
type storedDevice struct {
	Driver   string          `json:"driver"`
	Spec     json.RawMessage `json:"spec,omitempty"`
	Deleting bool            `json:"deleting,omitempty"`
	// PasswordRevision is the DeviceSpec.password_revision whose password is
	// active in the device.
	PasswordRevision int64 `json:"password_revision,omitempty"`
	// RestoreRevision is the last applied DeviceSpec.restore.revision.
	RestoreRevision int64  `json:"restore_revision,omitempty"`
	RestoreError    string `json:"restore_error,omitempty"`
	// CreatedResources: resources at creation (drivers that can't resize).
	CreatedResources json.RawMessage `json:"created_resources,omitempty"`
}

// Store persists desired device state to <data_dir>/state.json so devices
// keep running (and get cleaned up) across agent restarts without the dashboard.
type Store struct {
	mu   sync.Mutex
	file string
}

func newStore(dataDir string) *Store { return &Store{file: filepath.Join(dataDir, "state.json")} }

type persisted struct {
	Driver           string
	Spec             *agentv1.DeviceSpec
	Deleting         bool
	PasswordRevision int64
	RestoreRevision  int64
	RestoreError     string
	CreatedResources *agentv1.Resources
}

func (s *Store) load() (map[string]persisted, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]persisted{}
	b, err := os.ReadFile(s.file)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	var raw map[string]storedDevice
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	for id, d := range raw {
		p := persisted{Driver: d.Driver, Deleting: d.Deleting, PasswordRevision: d.PasswordRevision,
			RestoreRevision: d.RestoreRevision, RestoreError: d.RestoreError}
		if len(d.Spec) > 0 {
			spec := &agentv1.DeviceSpec{}
			if err := protojson.Unmarshal(d.Spec, spec); err != nil {
				return nil, err
			}
			p.Spec = spec
		}
		if len(d.CreatedResources) > 0 {
			r := &agentv1.Resources{}
			if err := protojson.Unmarshal(d.CreatedResources, r); err == nil {
				p.CreatedResources = r
			}
		}
		out[id] = p
	}
	return out, nil
}

func (s *Store) save(devs map[string]persisted) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw := map[string]storedDevice{}
	for id, d := range devs {
		sd := storedDevice{Driver: d.Driver, Deleting: d.Deleting, PasswordRevision: d.PasswordRevision,
			RestoreRevision: d.RestoreRevision, RestoreError: d.RestoreError}
		if d.Spec != nil {
			b, err := protojson.Marshal(d.Spec)
			if err != nil {
				return err
			}
			sd.Spec = b
		}
		if d.CreatedResources != nil {
			b, err := protojson.Marshal(d.CreatedResources)
			if err != nil {
				return err
			}
			sd.CreatedResources = b
		}
		raw[id] = sd
	}
	b, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.file + ".tmp"
	// Contains device passwords: owner-only.
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.file)
}
