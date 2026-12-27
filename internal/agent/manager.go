package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"google.golang.org/protobuf/proto"

	"github.com/finn-freitag/tb-agent/internal/adbkey"
	"github.com/finn-freitag/tb-agent/internal/artifact"
	"github.com/finn-freitag/tb-agent/internal/cloudinit"
	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/pubnet"
)

// EndpointResolver: see driver.EndpointResolver.
type EndpointResolver = driver.EndpointResolver

const (
	pollInterval   = 5 * time.Second
	resyncInterval = 30 * time.Second
	readyRecheck   = time.Minute
)

type device struct {
	id       string
	driver   string
	spec     *agentv1.DeviceSpec // nil for discovered devices without desired state
	deleting bool

	kick chan struct{}
	busy bool // Ensure/Destroy in progress

	appliedRev int64
	ensured    bool
	failures   int
	retryAt    time.Time

	status    *agentv1.DeviceStatus
	usageSent time.Time // last status sent because of changed resource usage
	readyAt   time.Time
	everReady bool // passed readiness at least once (first-boot messages are stale after that)
	destroyed bool

	// Password reset (DeviceSpec.password_revision): the revision whose
	// password is active in the device, the last error and when to retry.
	pwRev     int64
	pwErr     string
	pwRetryAt time.Time
	pwFails   int

	// Backups stored on the node and the last applied restore
	// (DeviceSpec.restore.revision) with its error.
	backups    []*backupMeta
	restoreRev int64
	restoreErr string

	// Image captures (DeviceSpec.image_captures), persisted.
	captures []*captureMeta
	// rejected maps artifact ids whose transfer is on hold to the hash of
	// the token the dashboard rejected (DeviceStatus.token_rejected_artifacts).
	rejected map[string]string
	// work is the running export/capture/artifact restore (cancellable).
	work *workItem

	// Resize state (DeviceStatus.applied_resources / resources_pending /
	// resize_error). createdRes: resources at creation, persisted, for
	// drivers that can't resize.
	applied       *agentv1.Resources
	resPending    bool
	resizeErr     string
	resizeRetryAt time.Time
	createdRes    *agentv1.Resources

	// publicState is the guest side of the public addresses.
	publicState driver.PublicNetworkState
}

// Manager reconciles desired device specs with the drivers.
type Manager struct {
	log      *slog.Logger
	drivers  map[string]driver.Driver
	licenses driver.Licenses
	store    *Store
	fwd      *Forwarder
	// gpu leases are pruned at startup for devices that no longer exist.
	gpu interface {
		Prune(keep func(deviceID string) bool) []string
	}
	// public owns the node side of public addresses (nil in tests).
	public *pubnet.Manager
	// adbKey answers adb AUTH challenges in readiness checks (nil = none).
	adbKey *adbkey.Key
	// backupDir holds device backups (default <data_dir>/backups).
	backupDir string
	// transferDir holds downloads, extracted artifacts and staged exports
	// and images (default <data_dir>/transfers).
	transferDir string
	// artifacts transfers artifacts to/from the dashboard (nil = none).
	artifacts *artifact.Client

	mu      sync.Mutex
	devices map[string]*device
	ctx     context.Context
	events  chan *agentv1.DeviceStatus
}

// NewManager creates a manager. Call Start before use.
func NewManager(log *slog.Logger, drivers map[string]driver.Driver, lic driver.Licenses, store *Store, fwd *Forwarder) *Manager {
	return &Manager{
		log: log, drivers: drivers, licenses: lic, store: store, fwd: fwd,
		devices: map[string]*device{},
		events:  make(chan *agentv1.DeviceStatus, 512),
	}
}

// Events delivers status changes (to be sent to the dashboard).
func (m *Manager) Events() <-chan *agentv1.DeviceStatus { return m.events }

// Start loads persisted state, discovers existing devices and starts workers.
func (m *Manager) Start(ctx context.Context) error {
	m.mu.Lock()
	m.ctx = ctx
	m.mu.Unlock()
	saved, err := m.store.load()
	if err != nil {
		return fmt.Errorf("agent: load state: %w", err)
	}
	m.mu.Lock()
	for id, p := range saved {
		d := m.newDevice(id, p.Driver)
		d.spec, d.deleting, d.pwRev = p.Spec, p.Deleting, p.PasswordRevision
		d.restoreRev, d.restoreErr = p.RestoreRevision, p.RestoreError
		d.createdRes = p.CreatedResources
		if !p.Deleting && m.public != nil {
			// All of them before the first sync: running devices keep their
			// routes and firewall across agent restarts.
			m.public.Set(id, p.Spec.GetPublicNetwork())
		}
	}
	m.mu.Unlock()
	if m.public != nil {
		go m.public.Run(ctx)
	}
	listed := true
	for name, drv := range m.drivers {
		list, err := drv.List(ctx)
		if err != nil {
			m.log.Warn("cannot list devices", "driver", name, "err", err)
			listed = false
			continue
		}
		m.mu.Lock()
		for _, st := range list {
			d, ok := m.devices[st.DeviceId]
			if !ok {
				m.log.Info("found device without desired state; waiting for dashboard", "device", st.DeviceId, "driver", name)
				d = m.newDevice(st.DeviceId, name)
			}
			d.status = st
		}
		m.mu.Unlock()
	}
	if listed && m.gpu != nil {
		// Only when every driver could list its devices: otherwise a
		// device of an unreachable driver would lose its GPU.
		m.mu.Lock()
		released := m.gpu.Prune(func(id string) bool { _, ok := m.devices[id]; return ok })
		m.mu.Unlock()
		for _, id := range released {
			m.log.Info("released GPU lease of a device that no longer exists", "device", id)
		}
	}
	m.mu.Lock()
	for id, d := range m.devices {
		d.backups = m.loadBackups(id)
		d.captures = m.loadCaptures(id)
	}
	// Leftovers of transfers that were running when the agent stopped
	// (partial restore downloads are kept for resuming).
	m.cleanTransfers()
	for _, d := range m.devices {
		go m.worker(d)
		m.kickLocked(d)
	}
	m.mu.Unlock()
	go m.poller(ctx)
	return nil
}

func (m *Manager) newDevice(id, drv string) *device {
	d := &device{id: id, driver: drv, kick: make(chan struct{}, 1)}
	m.devices[id] = d
	return d
}

func (m *Manager) kickLocked(d *device) {
	select {
	case d.kick <- struct{}{}:
	default:
	}
}

func (m *Manager) persistLocked() {
	out := map[string]persisted{}
	for id, d := range m.devices {
		if d.spec == nil && !d.deleting {
			continue
		}
		out[id] = persisted{Driver: d.driver, Spec: d.spec, Deleting: d.deleting, PasswordRevision: d.pwRev,
			RestoreRevision: d.restoreRev, RestoreError: d.restoreErr, CreatedResources: d.createdRes}
	}
	if err := m.store.save(out); err != nil {
		m.log.Error("cannot persist state", "err", err)
	}
}

// Statuses returns the last known status of every device.
func (m *Manager) Statuses() []*agentv1.DeviceStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*agentv1.DeviceStatus, 0, len(m.devices))
	for _, d := range m.devices {
		out = append(out, m.statusLocked(d))
	}
	return out
}

func (m *Manager) statusLocked(d *device) *agentv1.DeviceStatus {
	if d.status == nil {
		st := agentv1.DeviceState_DEVICE_STATE_PENDING
		if d.deleting {
			st = agentv1.DeviceState_DEVICE_STATE_DESTROYING
		}
		return m.withBackupsLocked(d, &agentv1.DeviceStatus{DeviceId: d.id, State: st, UpdatedUnix: time.Now().Unix(), PasswordRevision: d.pwRev, PasswordError: d.pwErr})
	}
	return m.withBackupsLocked(d, proto.Clone(d.status).(*agentv1.DeviceStatus))
}

func (m *Manager) withBackupsLocked(d *device, st *agentv1.DeviceStatus) *agentv1.DeviceStatus {
	st.Backups = m.backupStatusesLocked(d)
	st.RestoreRevision, st.RestoreError = d.restoreRev, d.restoreErr
	st.ImageCaptures = m.captureStatusesLocked(d)
	st.TokenRejectedArtifacts = rejectedList(d)
	st.AppliedResources, st.ResourcesPending, st.ResizeError = nil, d.resPending, d.resizeErr
	if d.applied != nil {
		st.AppliedResources = proto.Clone(d.applied).(*agentv1.Resources)
	}
	st.PublicNetwork = m.publicStatusLocked(d)
	return st
}

// Usage sums resources of running devices.
func (m *Manager) Usage() (ramMB, storageMB int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	storageMB += m.backupUsageLocked()
	for _, d := range m.devices {
		if d.status != nil {
			storageMB += d.status.StorageUsedMb
			if d.status.State == agentv1.DeviceState_DEVICE_STATE_RUNNING {
				ramMB += d.status.MemoryUsedMb
			}
		}
	}
	return
}

// SetDesired replaces the complete desired state (Welcome). Devices not in
// specs are destroyed.
func (m *Manager) SetDesired(specs []*agentv1.DeviceSpec) {
	want := map[string]bool{}
	for _, s := range specs {
		want[s.DeviceId] = true
		m.Apply(s)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, d := range m.devices {
		if !want[id] && !d.deleting {
			m.log.Info("device not in desired state, destroying", "device", id)
			d.deleting = true
			m.cancelUnwantedLocked(d)
			m.kickLocked(d)
		}
	}
	m.persistLocked()
}

// validDeviceID guards against IDs that could escape data directories or
// break backend object names (the dashboard sends UUIDs).
var validDeviceID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)

// Apply sets the desired spec of one device.
func (m *Manager) Apply(spec *agentv1.DeviceSpec) {
	if !validDeviceID.MatchString(spec.GetDeviceId()) {
		m.log.Error("ignoring device spec with invalid id", "device", spec.GetDeviceId())
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[spec.DeviceId]
	if ok && d.deleting {
		m.log.Warn("ignoring spec for device being destroyed", "device", spec.DeviceId)
		return
	}
	if ok && d.spec != nil && spec.Revision != 0 && spec.Revision < d.spec.Revision {
		return // stale
	}
	if !ok {
		d = m.newDevice(spec.DeviceId, spec.Driver)
		// A new device is provisioned with the spec's password.
		d.pwRev = spec.GetPasswordRevision()
		go m.worker(d)
	}
	if d.driver == "" {
		d.driver = spec.Driver
	}
	d.spec = proto.Clone(spec).(*agentv1.DeviceSpec)
	d.failures, d.retryAt, d.resizeRetryAt = 0, time.Time{}, time.Time{}
	// Fresh tokens release transfers on hold; removed work is cancelled.
	m.pruneRejectedLocked(d)
	m.cancelUnwantedLocked(d)
	m.persistLocked()
	m.kickLocked(d)
}

// Delete marks a device for destruction.
func (m *Manager) Delete(id string) {
	if !validDeviceID.MatchString(id) {
		m.log.Error("ignoring delete for invalid device id", "device", id)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		// Unknown: confirm so the dashboard can forget it.
		m.emitLocked(&agentv1.DeviceStatus{DeviceId: id, State: agentv1.DeviceState_DEVICE_STATE_DESTROYED, UpdatedUnix: time.Now().Unix()})
		return
	}
	d.deleting = true
	m.cancelUnwantedLocked(d)
	m.persistLocked()
	m.kickLocked(d)
}

func (m *Manager) emitLocked(st *agentv1.DeviceStatus) {
	select {
	case m.events <- proto.Clone(st).(*agentv1.DeviceStatus):
	default:
		// Dashboard not draining (disconnected): drop; Hello carries full state.
	}
}

// setStatusLocked stores and emits a status if it changed meaningfully.
func (m *Manager) setStatusLocked(d *device, st *agentv1.DeviceStatus) {
	old := d.status
	st.UpdatedUnix = time.Now().Unix()
	st.PasswordRevision, st.PasswordError = d.pwRev, d.pwErr
	m.withBackupsLocked(d, st)
	d.status = st
	if old == nil || old.State != st.State || old.Ready != st.Ready || old.Message != st.Message ||
		old.InternalIp != st.InternalIp || abs(old.StorageUsedMb-st.StorageUsedMb) >= 256 ||
		old.PasswordRevision != st.PasswordRevision || old.PasswordError != st.PasswordError ||
		!backupsEqual(old.Backups, st.Backups) || old.RestoreRevision != st.RestoreRevision || old.RestoreError != st.RestoreError ||
		!capturesEqual(old.ImageCaptures, st.ImageCaptures) || !slices.Equal(old.TokenRejectedArtifacts, st.TokenRejectedArtifacts) ||
		!proto.Equal(old.AppliedResources, st.AppliedResources) || old.ResourcesPending != st.ResourcesPending || old.ResizeError != st.ResizeError ||
		!proto.Equal(old.PublicNetwork, st.PublicNetwork) {
		m.emitLocked(st)
		d.usageSent = time.Now()
		return
	}
	// Measured usage (RAM, CPU, disk) is refreshed at most every 30 s.
	sent := d.usageSent
	if usageChanged(old, st) && time.Since(sent) >= usageInterval {
		m.emitLocked(st)
		d.usageSent = time.Now()
	}
}

// usageInterval limits status messages caused only by changed usage.
const usageInterval = 30 * time.Second

func usageChanged(old, st *agentv1.DeviceStatus) bool {
	diff := old.GetCpuUsedPercent() - st.GetCpuUsedPercent()
	return abs(old.MemoryUsedMb-st.MemoryUsedMb) >= 16 || old.StorageUsedMb != st.StorageUsedMb || diff >= 1 || diff <= -1
}

func abs(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

func (m *Manager) worker(d *device) {
	ctx := m.ctx
	t := time.NewTicker(resyncInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.kick:
		case <-t.C:
		}
		if m.step(ctx, d) {
			return
		}
	}
}

// step performs one reconcile step; returns true when the device is gone.
func (m *Manager) step(ctx context.Context, d *device) bool {
	m.mu.Lock()
	drv := m.drivers[d.driver]
	deleting := d.deleting
	var spec *agentv1.DeviceSpec
	if d.spec != nil {
		spec = proto.Clone(d.spec).(*agentv1.DeviceSpec)
	}
	if !d.retryAt.IsZero() && time.Now().Before(d.retryAt) {
		m.mu.Unlock()
		return false
	}
	if drv == nil {
		if deleting || spec != nil {
			m.setStatusLocked(d, &agentv1.DeviceStatus{DeviceId: d.id, State: agentv1.DeviceState_DEVICE_STATE_FAILED,
				Message: fmt.Sprintf("driver %q is not enabled on this node", d.driver)})
		}
		if deleting { // nothing we can do; forget it
			delete(m.devices, d.id)
			m.persistLocked()
			m.emitLocked(&agentv1.DeviceStatus{DeviceId: d.id, State: agentv1.DeviceState_DEVICE_STATE_DESTROYED})
			m.mu.Unlock()
			return true
		}
		m.mu.Unlock()
		return false
	}
	needEnsure := false
	if !deleting && spec != nil {
		needEnsure = !d.ensured || d.appliedRev != spec.Revision || powerMismatch(spec, d.status)
	}
	// A device that doesn't exist yet and is to be restored from an
	// artifact is created from it, never from the template image.
	checkNew := !deleting && spec != nil && needEnsure && spec.GetRestore().GetArtifact() != nil &&
		(artifactRestorePending(d) || failedArtifactCreate(d))
	// An artifact template image whose token was rejected: wait for a new one.
	imageHeld := false
	if id, ok := imageArtifact(spec); ok && !deleting && needEnsure {
		imageHeld = m.heldLocked(d, id)
	}
	if deleting || needEnsure {
		d.busy = true
	}
	fresh := d.status == nil
	m.mu.Unlock()

	if checkNew {
		if exists, ok := deviceExists(ctx, drv, d.id); !ok {
			m.mu.Lock()
			d.busy = false
			m.mu.Unlock()
			return false
		} else if !exists {
			m.mu.Lock()
			failed := failedArtifactCreate(d)
			if failed {
				st := m.statusLocked(d)
				st.State, st.Ready, st.Message = agentv1.DeviceState_DEVICE_STATE_FAILED, false, "Restore failed: "+d.restoreErr
				m.setStatusLocked(d, st)
			}
			m.mu.Unlock()
			if !failed {
				m.restoreArtifact(ctx, d, drv, spec, false)
			}
			m.mu.Lock()
			d.busy = false
			m.mu.Unlock()
			return false
		}
	}
	if imageHeld {
		m.mu.Lock()
		d.busy = false
		st := m.statusLocked(d)
		st.State, st.Message = agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Waiting for a new download token for the template image"
		m.setStatusLocked(d, st)
		m.mu.Unlock()
		return false
	}
	if needEnsure && !deleting && !fresh {
		// Pending resources are applied while stopped, before a start.
		m.resize(ctx, d, drv, true)
	}

	switch {
	case deleting:
		m.mu.Lock()
		m.setStatusLocked(d, &agentv1.DeviceStatus{DeviceId: d.id, State: agentv1.DeviceState_DEVICE_STATE_DESTROYING, Message: "Destroying"})
		m.mu.Unlock()
		m.fwd.Remove(d.id)
		err := drv.Destroy(ctx, d.id)
		if err == nil {
			err = m.applyPublic(ctx, d.id, nil)
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		d.busy = false
		if err != nil {
			m.failLocked(d, "destroy failed: "+err.Error())
			return false
		}
		m.licenses.Release(d.id)
		m.removeBackups(d.id)
		d.backups = nil
		delete(m.devices, d.id)
		m.persistLocked()
		m.setStatusLocked(d, &agentv1.DeviceStatus{DeviceId: d.id, State: agentv1.DeviceState_DEVICE_STATE_DESTROYED})
		m.log.Info("device destroyed", "device", d.id)
		return true

	case needEnsure:
		report := func(state agentv1.DeviceState, msg string) {
			m.mu.Lock()
			defer m.mu.Unlock()
			st := m.statusLocked(d)
			st.State, st.Message = state, msg
			m.setStatusLocked(d, st)
		}
		if fresh {
			report(agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Provisioning")
		}
		// Defense in depth: the hostname goes into seeds (meta-data, shell
		// and PowerShell scripts of the guest).
		err := cloudinit.ValidHostname(spec.GetHostname())
		// Firewall and released addresses first: a starting device is never
		// unfiltered, and a removed address is gone even if Ensure fails.
		if perr := m.applyPublic(ctx, d.id, spec); perr != nil {
			m.log.Warn("public addresses", "device", d.id, "err", perr)
		}
		if err == nil {
			err = drv.Ensure(ctx, spec, report)
		}
		if err == nil && spec.GetPublicNetwork() != nil {
			// The device's TAP exists now if it was started.
			if perr := m.applyPublic(ctx, d.id, spec); perr != nil {
				m.log.Warn("public addresses", "device", d.id, "err", perr)
			}
		}
		m.mu.Lock()
		d.busy = false
		if err != nil && errors.Is(err, artifact.ErrTokenRejected) {
			if id, ok := imageArtifact(spec); ok {
				m.log.Warn("template image download token rejected; waiting for a new one", "device", d.id, "artifact", id)
				m.rejectLocked(d, id, spec.GetTemplate().GetImage().GetDownloadToken())
				st := m.statusLocked(d)
				st.State, st.Message = agentv1.DeviceState_DEVICE_STATE_PROVISIONING, "Waiting for a new download token for the template image"
				m.setStatusLocked(d, st)
				m.mu.Unlock()
				return false
			}
		}
		if err != nil {
			m.log.Error("ensure failed", "device", d.id, "err", err)
			d.ensured = false // the retry has to call Ensure again
			m.failLocked(d, err.Error())
			m.mu.Unlock()
			return false
		}
		d.ensured, d.appliedRev, d.failures, d.retryAt = true, spec.Revision, 0, time.Time{}
		m.mu.Unlock()
	}
	m.runBackups(ctx, d, drv)
	m.mu.Lock()
	reensure := !d.ensured
	m.mu.Unlock()
	if reensure {
		return false // restored: the next step converges the device again
	}
	m.runCapturesStep(ctx, d, drv)
	m.resize(ctx, d, drv, false)
	m.setPassword(ctx, d, drv)
	m.refresh(ctx, d)
	return false
}

// passwordTimeout bounds one attempt to change a device password.
const passwordTimeout = 2 * time.Minute

// passwordPending reports whether the device should get a new password now.
func (m *Manager) passwordPendingLocked(d *device) bool {
	return d.spec != nil && !d.deleting && d.ensured && d.spec.GetPasswordRevision() != d.pwRev &&
		d.spec.GetPower() != agentv1.PowerState_POWER_STATE_STOPPED &&
		d.status != nil && d.status.State == agentv1.DeviceState_DEVICE_STATE_RUNNING && d.status.Ready &&
		!time.Now().Before(d.pwRetryAt)
}

// setPassword applies a reset password (DeviceSpec.password_revision) to a
// running, ready device. Failures are reported in DeviceStatus.password_error
// and retried with backoff; they don't fail the device.
func (m *Manager) setPassword(ctx context.Context, d *device, drv driver.Driver) {
	m.mu.Lock()
	if !m.passwordPendingLocked(d) {
		m.mu.Unlock()
		return
	}
	spec := proto.Clone(d.spec).(*agentv1.DeviceSpec)
	ps, ok := drv.(driver.PasswordSetter)
	if !ok {
		d.pwErr = fmt.Sprintf("the %s driver cannot change passwords of existing devices", d.driver)
		d.pwRetryAt = time.Now().Add(10 * time.Minute)
		m.setStatusLocked(d, m.statusLocked(d))
		m.mu.Unlock()
		return
	}
	d.busy = true
	m.mu.Unlock()

	m.log.Info("changing device password", "device", d.id, "password_revision", spec.GetPasswordRevision())
	actx, cancel := context.WithTimeout(ctx, passwordTimeout)
	err := ps.SetPassword(actx, spec)
	cancel()

	m.mu.Lock()
	defer m.mu.Unlock()
	d.busy = false
	if err != nil {
		m.log.Warn("changing device password failed", "device", d.id, "err", err)
		d.pwFails++
		d.pwErr = err.Error()
		d.pwRetryAt = time.Now().Add(min(time.Duration(1<<min(d.pwFails, 6))*10*time.Second, 10*time.Minute))
	} else {
		d.pwRev, d.pwErr, d.pwFails, d.pwRetryAt = spec.GetPasswordRevision(), "", 0, time.Time{}
		m.persistLocked()
	}
	m.setStatusLocked(d, m.statusLocked(d))
}

func (m *Manager) failLocked(d *device, msg string) {
	d.failures++
	backoff := time.Duration(1<<min(d.failures, 8)) * 5 * time.Second
	if backoff > 10*time.Minute {
		backoff = 10 * time.Minute
	}
	d.retryAt = time.Now().Add(backoff)
	st := m.statusLocked(d)
	st.State, st.Ready, st.Message = agentv1.DeviceState_DEVICE_STATE_FAILED, false, msg
	m.setStatusLocked(d, st)
	time.AfterFunc(backoff, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.kickLocked(d)
	})
}

func powerMismatch(spec *agentv1.DeviceSpec, st *agentv1.DeviceStatus) bool {
	if st == nil {
		return true
	}
	switch st.State {
	case agentv1.DeviceState_DEVICE_STATE_RUNNING:
		return spec.Power == agentv1.PowerState_POWER_STATE_STOPPED
	case agentv1.DeviceState_DEVICE_STATE_STOPPED:
		return spec.Power != agentv1.PowerState_POWER_STATE_STOPPED
	case agentv1.DeviceState_DEVICE_STATE_DESTROYED:
		return true // vanished: recreate
	}
	return false
}

func (m *Manager) poller(ctx context.Context) {
	t := time.NewTicker(pollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			m.fwd.Close()
			return
		case <-t.C:
		}
		m.mu.Lock()
		var ds []*device
		for _, d := range m.devices {
			if !d.busy && !d.deleting {
				ds = append(ds, d)
			}
		}
		m.mu.Unlock()
		for _, d := range ds {
			m.refresh(ctx, d)
		}
	}
}

// refresh polls the driver, runs readiness checks and syncs port forwards.
func (m *Manager) refresh(ctx context.Context, d *device) {
	m.mu.Lock()
	drv := m.drivers[d.driver]
	var spec *agentv1.DeviceSpec
	if d.spec != nil {
		spec = proto.Clone(d.spec).(*agentv1.DeviceSpec)
	}
	prev := m.statusLocked(d)
	readyAt := d.readyAt
	everReady := d.everReady
	failed := d.status != nil && d.status.State == agentv1.DeviceState_DEVICE_STATE_FAILED && !d.retryAt.IsZero()
	m.mu.Unlock()
	if drv == nil || failed {
		return
	}
	st, err := drv.Status(ctx, d.id)
	if err != nil {
		m.log.Warn("status failed", "device", d.id, "err", err)
		return
	}
	// Keep a provisioning message while the guest boots for the first time.
	if st.Message == "" && prev.State == agentv1.DeviceState_DEVICE_STATE_PROVISIONING && st.State == agentv1.DeviceState_DEVICE_STATE_RUNNING && !prev.Ready {
		st.Message = "Booting"
	}

	public := publicState(ctx, drv, spec)

	var rules []Rule
	if st.State == agentv1.DeviceState_DEVICE_STATE_RUNNING && spec != nil {
		for _, svc := range spec.Services {
			rules = append(rules, Rule{PublicPort: svc.PublicPort, Service: svc.Name, Target: m.endpoint(ctx, drv, d.id, st.InternalIp, svc.Name, svc.InternalPort)})
		}
		// Readiness.
		kind := spec.GetTemplate().GetReadiness()
		if prev.Ready && time.Since(readyAt) < readyRecheck && prev.InternalIp == st.InternalIp {
			st.Ready = true
		} else {
			port := defaultPorts[kind]
			for _, svc := range spec.Services {
				if svc.Name == kind && svc.InternalPort > 0 {
					port = svc.InternalPort
				}
			}
			ep := ""
			if kind == "none" || kind == "" {
				ep = "-"
			} else {
				ep = m.endpoint(ctx, drv, d.id, st.InternalIp, kind, port)
			}
			st.Ready = checkReadyWith(ctx, kind, ep, m.adbKey)
			if st.Ready {
				readyAt = time.Now()
			}
		}
		// Drivers keep their last provisioning message (e.g. "Installing
		// Windows"); it no longer applies once the guest answered.
		switch {
		case st.Ready:
			st.Message = ""
			everReady = true
		case st.Message == "" || everReady:
			st.Message = "Booting"
		}
	}
	m.fwd.Sync(d.id, rules)

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.devices[d.id]; !ok || d.busy || d.deleting {
		return
	}
	d.readyAt = readyAt
	d.everReady = everReady
	d.publicState = public
	m.setStatusLocked(d, st)
	if spec != nil && d.ensured && (powerMismatch(spec, st) || m.passwordPendingLocked(d) || m.backupsPendingLocked(d)) {
		m.kickLocked(d)
	}
}

func (m *Manager) endpoint(ctx context.Context, drv driver.Driver, id, ip, service string, port int32) string {
	if r, ok := drv.(EndpointResolver); ok {
		if ep, handled := r.ServiceEndpoint(ctx, id, service); handled {
			return ep
		}
	}
	if ip == "" {
		return ""
	}
	if port == 0 {
		port = defaultPorts[service]
	}
	return net.JoinHostPort(ip, strconv.Itoa(int(port)))
}
