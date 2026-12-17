// Command tb-agent is the Tossbox node agent.
//
//	tb-agent [-config /etc/tb-agent/node.yaml]          run the agent
//	tb-agent check [-config /etc/tb-agent/node.yaml]    validate config, print capabilities
//	tb-agent version
//
// On Windows, tb-agent also runs as a Windows service (see service_windows.go):
//
//	tb-agent service install [-config C:\ProgramData\tb-agent\node.yaml]
//	tb-agent service uninstall
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/finn-freitag/tb-agent/internal/agent"
	"github.com/finn-freitag/tb-agent/internal/config"
	"github.com/finn-freitag/tb-agent/internal/version"
	"github.com/finn-freitag/tb-agent/internal/winsec"
)

func main() {
	args := os.Args[1:]
	cmd := "run"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	if cmd == "service" {
		os.Exit(serviceCommand(args))
	}
	fs := flag.NewFlagSet("tb-agent", flag.ExitOnError)
	cfgPath := fs.String("config", envOr("TB_AGENT_CONFIG", config.DefaultPath()), "path to node config")
	_ = fs.Parse(args)

	switch cmd {
	case "version":
		fmt.Println("tb-agent", version.Version)
		return
	case "run", "check":
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q (use run, check, version or service)\n", cmd)
		os.Exit(2)
	}
	if cmd == "run" && runningAsService() {
		os.Exit(runService(*cfgPath))
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	log := newLogger(cfg, os.Stderr)
	if cmd == "run" {
		protectState(cfg, *cfgPath, log)
	}

	a, err := agent.New(cfg, log)
	if err != nil {
		log.Error("startup failed", "err", err)
		os.Exit(1)
	}

	if cmd == "check" {
		check(cfg, a)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg, a, log); err != nil {
		os.Exit(1)
	}
}

func run(ctx context.Context, cfg *config.Config, a *agent.Agent, log *slog.Logger) error {
	log.Info("tb-agent starting", "version", version.Version, "node", cfg.Name, "dashboard", cfg.Dashboard.Endpoint, "drivers", cfg.DriverNames())
	if err := a.Run(ctx); err != nil {
		log.Error("agent stopped", "err", err)
		return err
	}
	return nil
}

func newLogger(cfg *config.Config, w io.Writer) *slog.Logger {
	level := slog.LevelInfo
	if cfg.LogLevel == "debug" {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level}))
}

func check(cfg *config.Config, a *agent.Agent) {
	fmt.Printf("node:           %s\n", cfg.Name)
	fmt.Printf("dashboard:      %s (token set: %v)\n", cfg.Dashboard.Endpoint, cfg.Dashboard.Token != "")
	fmt.Printf("data_dir:       %s\n", cfg.DataDir)
	fmt.Printf("listen_address: %s\n", cfg.ListenAddress)
	fmt.Printf("limits:         ram=%d MB cpu=%d%% storage=%d GB (0 = unlimited)\n", cfg.RAMLimitMB, cfg.CPULimitPct, cfg.StorageLimitGB)
	fmt.Printf("drivers:        %v\n", cfg.DriverNames())
	c, err := net.DialTimeout("tcp", cfg.Dashboard.Endpoint, 5*time.Second)
	if err != nil {
		fmt.Printf("dashboard reachable: NO (%v)\n", err)
	} else {
		c.Close()
		fmt.Println("dashboard reachable: yes")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	b, _ := protojson.MarshalOptions{Multiline: true, Indent: "  "}.Marshal(a.Capabilities(ctx))
	fmt.Printf("capabilities:\n%s\n", b)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// protectState restricts the data directory and the node config to SYSTEM
// and Administrators on Windows (no-op elsewhere, where 0600/0700 apply).
// Failing is not fatal for an interactive run but is logged loudly.
func protectState(cfg *config.Config, cfgPath string, log *slog.Logger) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		log.Warn("create data_dir", "err", err)
		return
	}
	if err := winsec.Protect(cfg.DataDir, cfgPath); err != nil {
		log.Warn("could not restrict access to the agent's state (client key, passwords, license keys): fix the permissions of data_dir and the config manually", "err", err)
	}
}
