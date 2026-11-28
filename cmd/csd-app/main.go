// Command csd-app serves the web UI, the public REST API (/api/v1), the
// terminal WebSocket and the MCP endpoint (/mcp) on explicitly configured
// listeners. See docs/01-architecture.md and docs/02-interfaces.md.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"github.com/perrosenlind/consoleserver/internal/obs"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/brokerclient"
	"github.com/perrosenlind/consoleserver/internal/app/mcp"
	"github.com/perrosenlind/consoleserver/internal/app/server"
	"github.com/perrosenlind/consoleserver/internal/app/webui"
	"github.com/perrosenlind/consoleserver/internal/app/ws"
)

// version is the build version; the Makefile sets obs.Version
// (-ldflags "-X .../internal/obs.Version=..."), the single source for all binaries.
var version = obs.Version

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, " ") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

type options struct {
	listens       listFlag
	allowWildcard bool
	brokerURL     string
	agentURL      string
	stateDir      string
	pkiDir        string
	insecureDev   bool
	logLevel      string
	showVersion   bool
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func parseFlags(args []string, stderr io.Writer) (*options, error) {
	o := &options{}
	fs := flag.NewFlagSet("csd-app", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Var(&o.listens, "listen", "public listener `host:port[,tls=self-signed|uploaded|plain][,cert=FILE,key=FILE]` (repeatable)")
	fs.BoolVar(&o.allowWildcard, "allow-wildcard", false, "permit binding 0.0.0.0 / :: (all interfaces)")
	fs.StringVar(&o.brokerURL, "broker-url", "", "broker internal API URL (default https://127.0.0.1:7444; http:// with --insecure-dev)")
	fs.StringVar(&o.agentURL, "agent-url", "", "host agent internal API URL (default https://127.0.0.1:7443; \"none\" disables)")
	fs.StringVar(&o.stateDir, "state-dir", envOr("CSD_STATE_DIR", "/var/lib/csd"), "state directory")
	fs.StringVar(&o.pkiDir, "pki-dir", "", "directory with the app mTLS cert.pem/key.pem/ca.pem (default <state-dir>/pki/app)")
	fs.BoolVar(&o.insecureDev, "insecure-dev", false, "local development: plain HTTP on loopback and non-mTLS broker/agent connections")
	fs.StringVar(&o.logLevel, "log-level", envOr("CSD_LOG_LEVEL", "info"), "debug|info|warn|error")
	fs.BoolVar(&o.showVersion, "version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	scheme := "https"
	if o.insecureDev {
		scheme = "http"
		if len(o.listens) == 0 {
			o.listens = listFlag{"127.0.0.1:8080,tls=plain"}
		}
	}
	if o.brokerURL == "" {
		o.brokerURL = scheme + "://127.0.0.1:7444"
	}
	if o.agentURL == "" {
		o.agentURL = scheme + "://127.0.0.1:7443"
	}
	if o.pkiDir == "" {
		o.pkiDir = filepath.Join(o.stateDir, "pki", "app")
	}
	if !o.insecureDev {
		for _, u := range []string{o.brokerURL, o.agentURL} {
			if strings.HasPrefix(u, "http://") {
				return nil, fmt.Errorf("%s: plain http to internal services requires --insecure-dev", u)
			}
		}
	}
	return o, nil
}

func newLogger(level string, w io.Writer) (*slog.Logger, error) {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("log level %q: %w", level, err)
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: l})).With("service", "csd-app"), nil
}

// run is main without process exit, for tests.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	o, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}
	if o.showVersion {
		_, _ = fmt.Fprintln(stdout, "csd-app", version)
		return nil
	}
	log, err := newLogger(o.logLevel, stderr)
	if err != nil {
		return err
	}
	slog.SetDefault(log)

	var listeners []server.Listener
	for _, s := range o.listens {
		l, err := server.ParseListen(s)
		if err != nil {
			return err
		}
		if o.insecureDev && (l.TLS != server.TLSPlain || !server.IsLoopback(l.Host())) {
			return fmt.Errorf("--insecure-dev only allows plain loopback listeners, got %q", s)
		}
		listeners = append(listeners, l)
	}

	var brokerTLS, agentTLS *tls.Config
	if !o.insecureDev {
		if brokerTLS, err = clientTLS(o.pkiDir, "broker"); err != nil {
			return err
		}
		if agentTLS, err = clientTLS(o.pkiDir, "agent"); err != nil {
			return err
		}
	} else {
		log.Warn("INSECURE DEV MODE: plain HTTP listeners and no mTLS to broker/agent")
	}

	bc, err := brokerclient.New(o.brokerURL, brokerTLS, brokerclient.Options{Logger: log})
	if err != nil {
		return err
	}
	deps := api.Deps{Broker: bc, Logs: bc, Version: version, Logger: log,
		Health: map[string]api.HealthFunc{"broker": bc.Health}}
	if o.agentURL != "none" {
		ac, err := agentclient.New(o.agentURL, agentTLS, nil)
		if err != nil {
			return err
		}
		deps.Agent = ac
		deps.Health["agent"] = ac.Health
	}
	// Repositories default to in-memory until internal/db is wired in.
	a := api.New(deps)
	d := a.Deps()

	m := mcp.NewServer(mcp.Options{Version: version, Logger: log,
		Instructions: "csd console server: use list_adapters/list_sessions, open_session, then read_output (cursor next_seq) and send_input or send_and_expect."})
	core := mcp.CoreDeps{Broker: bc, Adapters: d.Adapters, Devices: d.Devices, Bookmarks: d.Bookmarks, Agent: d.Agent}
	if err := m.Register(mcp.Core(core)); err != nil {
		return err
	}
	m.RegisterResources(mcp.CoreResources(core))

	h := server.NewHandler(server.Handlers{
		API: a, Stream: ws.New(bc, ws.Options{Logger: log}), MCP: m, WebUI: webui.New(),
	}, log)
	srv, err := server.New(server.Config{Listeners: listeners, AllowWildcard: o.allowWildcard, StateDir: o.stateDir, Logger: log}, h)
	if err != nil {
		return err
	}
	log.Info("csd-app starting", "version", version, "broker", o.brokerURL, "agent", o.agentURL)
	err = srv.Run(ctx)
	log.Info("csd-app stopped")
	return err
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "csd-app:", err)
		os.Exit(1)
	}
}
