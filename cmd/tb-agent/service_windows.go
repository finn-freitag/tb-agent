package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/finn-freitag/tb-agent/internal/agent"
	"github.com/finn-freitag/tb-agent/internal/config"
	"github.com/finn-freitag/tb-agent/internal/winsec"
)

const serviceName = "tb-agent"

func runningAsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// runService runs the agent under the service control manager. Logs go to
// <data_dir>\tb-agent.log; start-up errors also to the Windows event log.
func runService(cfgPath string) int {
	elog, _ := eventlog.Open(serviceName)
	fail := func(err error) int {
		if elog != nil {
			_ = elog.Error(1, err.Error())
		}
		return 1
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fail(err)
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fail(err)
	}
	// At every start: data_dir (client key, devices.json with passwords,
	// licenses.json, seed ISOs) and the config must not be readable by
	// local users, whatever %ProgramData% hands down.
	if err := winsec.Protect(cfg.DataDir, cfgPath); err != nil {
		return fail(err)
	}
	lf, err := os.OpenFile(filepath.Join(cfg.DataDir, "tb-agent.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fail(err)
	}
	defer lf.Close()
	log := newLogger(cfg, lf)
	a, err := agent.New(cfg, log)
	if err != nil {
		log.Error("startup failed", "err", err)
		return fail(err)
	}
	h := &service{run: func(ctx context.Context) error { return run(ctx, cfg, a, log) }}
	if err := svc.Run(serviceName, h); err != nil {
		return fail(err)
	}
	return h.code
}

type service struct {
	run  func(ctx context.Context) error
	code int
}

// Execute implements svc.Handler.
func (s *service) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				s.code = 1
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(30 * time.Second):
				}
				return false, 0
			}
		}
	}
}

// serviceCommand handles "tb-agent service install|uninstall".
func serviceCommand(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: tb-agent service install [-config path] | uninstall")
		return 2
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("service", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath(), "path to node config")
	_ = fs.Parse(args)
	var err error
	switch sub {
	case "install":
		err = installService(*cfgPath)
	case "uninstall":
		err = uninstallService()
	default:
		fmt.Fprintf(os.Stderr, "unknown service command %q (use install or uninstall)\n", sub)
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tb-agent service:", err)
		return 1
	}
	return 0
}

func installService(cfgPath string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if cfgPath, err = filepath.Abs(cfgPath); err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	// Before the service exists and starts: restrict state and config to
	// SYSTEM and Administrators.
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	if err := winsec.Protect(cfg.DataDir, cfgPath); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		s.Close()
		return fmt.Errorf("service %s already exists (uninstall it first)", serviceName)
	}
	// mgr quotes the executable and each argument.
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName:      "Tossbox node agent",
		Description:      "Runs Tossbox devices on this host (tb-agent).",
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
	}, "run", "-config", cfgPath)
	if err != nil {
		return err
	}
	defer s.Close()
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, 86400)
	_ = eventlog.InstallAsEventCreate(serviceName, eventlog.Error|eventlog.Warning|eventlog.Info)
	if err := s.Start(); err != nil {
		return fmt.Errorf("installed, but start failed: %w", err)
	}
	fmt.Println("service", serviceName, "installed and started")
	return nil
}

func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("service %s is not installed", serviceName)
	}
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		_, _ = s.Control(svc.Stop)
		for i := 0; i < 30; i++ {
			if st, err := s.Query(); err != nil || st.State == svc.Stopped {
				break
			}
			time.Sleep(time.Second)
		}
	}
	if err := s.Delete(); err != nil {
		return err
	}
	_ = eventlog.Remove(serviceName)
	fmt.Println("service", serviceName, "removed")
	return nil
}
