// Command csd-recovery is the minimal recovery / safe-mode web UI (requirements §82, ADR-016).
// It is independent of csd-app, csd-broker and the database; see internal/recovery.
//
// Environment: CSD_RECOVERY_LISTEN (default 127.0.0.1:8080), CSD_RECOVERY_MODE=1 (additionally
// bind the management address from csd.yaml on port 8080 over self-signed TLS),
// CSD_RECOVERY_ALLOWED_HOSTS (extra Host header names, comma separated).
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/perrosenlind/consoleserver/internal/obs"
	"github.com/perrosenlind/consoleserver/internal/recovery"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr, nil))
}

// run is main without process globals; serve replaces Server.Serve in tests.
func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer,
	serve func(*recovery.Server, []recovery.Listener) error) int {
	fs := flag.NewFlagSet("csd-recovery", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to csd.yaml (default $CSD_CONFIG or /etc/csd/csd.yaml)")
	version := fs.Bool("version", false, "print the version")
	health := fs.Bool("healthcheck", false, "query the local /healthz and exit 0 (healthy) or 1")
	logLevel := fs.String("log-level", "info", "log level")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *version {
		fmt.Fprintln(stdout, "csd-recovery", obs.Version)
		return 0
	}
	opt := recovery.Options{ConfigPath: *cfgPath}
	if opt.ConfigPath == "" {
		opt.ConfigPath = getenv("CSD_CONFIG")
	}
	if opt.ConfigPath == "" {
		opt.ConfigPath = recovery.DefaultConfig
	}
	opt.FromEnv(getenv)
	if opt.Listen == "" {
		opt.Listen = recovery.DefaultListen
	}
	log, err := obs.NewLogger(stderr, "csd-recovery", *logLevel)
	if err != nil {
		fmt.Fprintln(stderr, "csd-recovery:", err)
		return 2
	}
	opt.Logger = log
	mgmt := ""
	if opt.Mode {
		if mgmt, err = recovery.MgmtHost(opt.ConfigPath); err != nil {
			log.Warn("recovery mode: management address unknown; serving on the configured listen address and loopback", "err", err)
		}
	}
	ls := recovery.ListenAddrs(opt.Listen, opt.Mode, mgmt)
	if *health {
		hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if err := recovery.Healthcheck(hctx, ls); err != nil {
			fmt.Fprintln(stderr, "csd-recovery: unhealthy:", err)
			return 1
		}
		return 0
	}
	srv, err := recovery.New(opt, ls)
	if err != nil {
		log.Error("init", "err", err)
		return 1
	}
	if serve == nil {
		serve = func(s *recovery.Server, ls []recovery.Listener) error {
			return serveReal(ctx, log, s, ls)
		}
	}
	log.Info("csd-recovery starting", "mode", opt.Mode, "listeners", len(ls))
	if err := serve(srv, ls); err != nil {
		log.Error("serve", "err", err)
		return 1
	}
	return 0
}

func serveReal(ctx context.Context, log *slog.Logger, s *recovery.Server, ls []recovery.Listener) error {
	needTLS := false
	for _, l := range ls {
		needTLS = needTLS || l.TLS
	}
	if !needTLS {
		return s.Serve(ctx, ls, nil, nil)
	}
	cert, err := recovery.SelfSignedCert(s.TLSDir(), recovery.Hosts(ls), time.Now())
	if err != nil {
		return err
	}
	log.Info("TLS certificate ready", "dir", s.TLSDir())
	return s.Serve(ctx, ls, &cert, nil)
}
