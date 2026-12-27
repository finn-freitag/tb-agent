// Package agent is the node agent core: it enrolls with the dashboard, keeps
// the control stream open, reconciles desired device state with the enabled
// drivers, runs readiness checks and forwards service ports.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	agentv1 "github.com/finn-freitag/tb-proto/gen/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"github.com/finn-freitag/tb-agent/internal/adbkey"
	"github.com/finn-freitag/tb-agent/internal/artifact"
	"github.com/finn-freitag/tb-agent/internal/config"
	"github.com/finn-freitag/tb-agent/internal/driver"
	"github.com/finn-freitag/tb-agent/internal/gpu"
	"github.com/finn-freitag/tb-agent/internal/hostinfo"
	"github.com/finn-freitag/tb-agent/internal/images"
	"github.com/finn-freitag/tb-agent/internal/licenses"
	"github.com/finn-freitag/tb-agent/internal/pubnet"
)

// Agent wires everything together.
type Agent struct {
	cfg      *config.Config
	log      *slog.Logger
	drivers  map[string]driver.Driver
	licenses *licenses.Manager
	images   *images.Store
	mgr      *Manager
	fwd      *Forwarder
	sources  *SourceFilter

	// artMu guards the connection used for artifact transfers.
	artMu   sync.Mutex
	artConn *grpc.ClientConn
	artNode string
}

// New builds the agent and instantiates all enabled drivers.
func New(cfg *config.Config, log *slog.Logger) (*Agent, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("agent: data dir: %w", err)
	}
	img, err := images.New(filepath.Join(cfg.DataDir, "images"), log.With("component", "images"))
	if err != nil {
		return nil, err
	}
	lic, err := licenses.New(cfg.LicensePools, cfg.DataDir)
	if err != nil {
		return nil, err
	}
	adbKey, err := adbkey.LoadOrCreate(filepath.Join(cfg.DataDir, "adbkey"))
	if err != nil {
		return nil, fmt.Errorf("agent: adb key: %w", err)
	}
	gpus, err := gpu.New(cfg.GPU, cfg.DataDir)
	if err != nil {
		return nil, err
	}
	a := &Agent{cfg: cfg, log: log, drivers: map[string]driver.Driver{}, licenses: lic, images: img}
	for _, name := range cfg.DriverNames() {
		dir := filepath.Join(cfg.DataDir, "drivers", name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		drv, err := driver.New(name, driver.Env{
			NodeName: cfg.Name,
			DataDir:  dir,
			Images:   img,
			Licenses: lic,
			Log:      log.With("driver", name),

			ADBPublicKey: adbKey.PublicKey("tossbox-agent@" + cfg.Name),
			GPU:          gpus,
		}, cfg.DriverConfig(name))
		if err != nil {
			return nil, fmt.Errorf("agent: driver %s: %w", name, err)
		}
		a.drivers[name] = drv
	}
	a.sources = NewSourceFilter(cfg.AllowedSources, cfg.Dashboard.Endpoint, log.With("component", "forward"))
	a.fwd = NewForwarder(cfg.ListenAddress, a.sources, log.With("component", "forward"))
	a.mgr = NewManager(log.With("component", "reconciler"), a.drivers, lic, newStore(cfg.DataDir), a.fwd)
	a.mgr.gpu = gpus
	a.mgr.public = pubnet.New(cfg.PublicAddresses, log.With("component", "public-addresses"))
	a.mgr.adbKey = adbKey
	arts := artifact.NewClient(a.artifactsClient, log.With("component", "artifacts"))
	a.mgr.artifacts = arts
	img.SetArtifacts(arts)
	return a, nil
}

// Manager exposes the reconciler (used by tests and tools).
func (a *Agent) Manager() *Manager { return a.mgr }

// Run starts the reconciler and the dashboard connection; blocks until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	if err := a.mgr.Start(ctx); err != nil {
		return err
	}
	go a.sources.Run(ctx)
	a.runClient(ctx)
	return nil
}

// Capabilities reports what this node can do (sent in Hello).
func (a *Agent) Capabilities(ctx context.Context) *agentv1.Capabilities { return a.capabilities(ctx) }

func (a *Agent) capabilities(ctx context.Context) *agentv1.Capabilities {
	total, _ := hostinfo.StorageGB(a.cfg.DataDir)
	c := &agentv1.Capabilities{
		Arch:          hostinfo.Arch(),
		Os:            hostinfo.OS(),
		HostCores:     hostinfo.Cores(),
		HostRamMb:     hostinfo.RAMMB(),
		HostStorageGb: total,
		Limits: &agentv1.NodeLimits{
			RamMb:      a.cfg.RAMLimitMB,
			CpuPercent: a.cfg.CPULimitPct,
			StorageGb:  a.cfg.StorageLimitGB,
		},
		LicensePools: a.licenses.Pools(),
		LocalImages:  a.images.Local(),
	}
	publicErr := a.mgr.public.Supported(ctx)
	for _, name := range a.cfg.DriverNames() {
		dc := a.drivers[name].Capabilities(ctx)
		if dc == nil {
			dc = &agentv1.DriverCapabilities{Name: name}
		}
		if _, ok := a.drivers[name].(driver.PasswordSetter); ok {
			dc.PasswordReset = true
		}
		if b, ok := a.drivers[name].(driver.Backuper); ok && b.BackupsSupported() {
			dc.Backups = true
		}
		if b, ok := a.drivers[name].(driver.ArtifactBackuper); ok && dc.Backups && b.BackupArtifactsSupported() {
			dc.BackupArtifacts = true
		}
		if c, ok := a.drivers[name].(driver.ImageCapturer); ok && c.ImageCaptureSupported() {
			dc.ImageCapture = true
		}
		if p, ok := a.drivers[name].(driver.PublicNetworker); ok && p.PublicNetworkSupported() {
			dc.PublicAddresses = publicErr == nil
			if publicErr != nil && !errors.Is(publicErr, pubnet.ErrDisabled) {
				if dc.Message != "" {
					dc.Message += "; "
				}
				dc.Message += publicErr.Error()
			}
		}
		if r, ok := a.drivers[name].(driver.Resizer); ok {
			if rc := r.ResizeCapabilities(); rc != nil && (rc.CpuRam || rc.CpuRamLive || rc.Disk || rc.DiskLive) {
				dc.Resize = rc
			}
		}
		c.Drivers = append(c.Drivers, dc)
	}
	return c
}

func (a *Agent) cpuPercent() float64 { return hostinfo.CPUPercent() }

func protoEqual(a, b proto.Message) bool { return proto.Equal(a, b) }
