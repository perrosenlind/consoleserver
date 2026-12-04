// Command csd-app serves the web UI, the public REST API (/api/v1), the
// terminal WebSocket and the MCP endpoint (/mcp) on explicitly configured
// listeners, and hosts the app's logical services (events/triggers,
// notifications, files, transfers, secrets, vendors, config management,
// risk/approvals, workflows, plugins). See docs/01-architecture.md and
// docs/02-interfaces.md.
//
// systemd contract (Type=notify, WatchdogSec=30s): READY=1 after config,
// certificates and listeners are up; WATCHDOG=1 every WATCHDOG_USEC/2 while
// the HTTP stack and the database answer; STOPPING=1 on shutdown.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/acme"
	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/app/brokerclient"
	"github.com/perrosenlind/consoleserver/internal/app/server"
	"github.com/perrosenlind/consoleserver/internal/app/updatewire"
	"github.com/perrosenlind/consoleserver/internal/app/wiring"
	"github.com/perrosenlind/consoleserver/internal/config"
	"github.com/perrosenlind/consoleserver/internal/db"
	"github.com/perrosenlind/consoleserver/internal/obs"
	"github.com/perrosenlind/consoleserver/internal/pki"
)

type options struct {
	userArgs      []string // `csd-app [flags] user ...` subcommand arguments (nil = daemon)
	configPath    string
	insecureDev   bool
	allowWildcard bool
	showVersion   bool
	healthcheck   bool
	listens       []string
	brokerURL     string // overrides app.broker_url (dev; http:// needs --insecure-dev)
	agentURL      string // overrides app.agent_url; "none" disables the agent
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, " ") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func parseFlags(args []string, stderr io.Writer) (*options, error) {
	o := &options{}
	fs := flag.NewFlagSet("csd-app", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfg := config.AddFlag(fs)
	var listens listFlag
	fs.Var(&listens, "listen", "override listeners: `host:port[,tls=self-signed|uploaded|plain][,cert=F,key=F][,service=web|api|mcp]` (repeatable)")
	fs.BoolVar(&o.allowWildcard, "allow-wildcard", false, "permit binding 0.0.0.0 / :: for --listen overrides")
	fs.BoolVar(&o.insecureDev, "insecure-dev", false, "local development: plain HTTP to broker/agent (http:// URLs), plain loopback listeners only")
	fs.BoolVar(&o.showVersion, "version", false, "print version and exit")
	fs.StringVar(&o.brokerURL, "broker-url", "", "override app.broker_url (http:// only with --insecure-dev)")
	fs.StringVar(&o.agentURL, "agent-url", "", "override app.agent_url (\"none\" disables the host agent)")
	fs.BoolVar(&o.healthcheck, "healthcheck", false, "probe GET /api/v1/health on the first listener; exit 0 if healthy")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		if fs.Arg(0) != "user" {
			return nil, fmt.Errorf("unexpected arguments: %v", fs.Args())
		}
		o.userArgs = append([]string{}, fs.Args()[1:]...)
	}
	o.configPath = *cfg
	o.listens = listens
	return o, nil
}

// listeners resolves the public listeners: --listen overrides, else the
// set saved through the settings API, else csd.yaml.
func listeners(ctx context.Context, o *options, c *config.Config, d *db.DB, log *slog.Logger) ([]server.Listener, error) {
	var ls []server.Listener
	if len(o.listens) > 0 {
		for _, s := range o.listens {
			l, err := server.ParseListen(s)
			if err != nil {
				return nil, err
			}
			l.AllowAny = o.allowWildcard
			ls = append(ls, l)
		}
	}
	// Listeners saved through the settings API are bound on top of these
	// after start (wiring.App.AttachServer); csd.yaml listeners always stay.
	if ls == nil {
		var err error
		if ls, err = wiring.MapListeners(c.App.Listeners); err != nil {
			return nil, err
		}
	}
	if o.insecureDev {
		for _, l := range ls {
			if l.TLS != server.TLSPlain || !server.IsLoopback(l.Host()) {
				return nil, fmt.Errorf("--insecure-dev only allows plain loopback listeners, got %s (%s)", l.Address, l.TLS)
			}
		}
	}
	return ls, nil
}

// healthcheck probes the first listener's /api/v1/health.
func healthcheck(ctx context.Context, ls []server.Listener, stdout io.Writer) error {
	if len(ls) == 0 {
		return errors.New("no listeners configured")
	}
	l := ls[0]
	for _, c := range ls { // /api/v1 is not served on mcp-only listeners
		if c.Service != server.ServiceMCP {
			l = c
			break
		}
	}
	host, port, err := net.SplitHostPort(l.Address)
	if err != nil {
		return err
	}
	if server.IsWildcard(host) {
		host = "127.0.0.1"
	}
	scheme := "https"
	if l.TLS == server.TLSPlain {
		scheme = "http"
	}
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		// Self-signed local certificate; this only checks liveness.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+net.JoinHostPort(host, port)+"/api/v1/health", nil)
	if err != nil {
		return err
	}
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(stdout, io.LimitReader(res.Body, 64<<10))
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("health: HTTP %d", res.StatusCode)
	}
	return nil
}

// internalTLS builds the mTLS client configs to broker and agent from the
// pki Rotator (renewal at 2/3 lifetime via the agent; expected server
// identities "broker" and "agent").
func internalTLS(c *config.Config, log *slog.Logger) (*pki.Rotator, error) {
	return pki.NewRotator(pki.RotatorOptions{StateDir: c.StateDir, Component: pki.IdentityApp,
		AgentURL: c.App.AgentURL, Logger: log})
}

// run is main without process exit, for tests.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	o, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}
	if o.userArgs != nil {
		// User administration works on the database only; no broker,
		// agent, TLS or listeners (ADR-028 §11).
		return runUser(ctx, o.configPath, o.userArgs, userStdin, stdout, stderr)
	}
	if o.showVersion {
		_, _ = fmt.Fprintln(stdout, "csd-app", obs.Version)
		return nil
	}
	c, err := config.Load(o.configPath)
	if err != nil {
		return err
	}
	if o.brokerURL != "" {
		c.App.BrokerURL = o.brokerURL
	}
	if o.agentURL != "" {
		c.App.AgentURL = o.agentURL
	}
	log, err := obs.NewLogger(stderr, "csd-app", c.Log.Level)
	if err != nil {
		return err
	}
	slog.SetDefault(log)

	if o.healthcheck {
		ls, err := listeners(ctx, o, c, nil, log)
		if err != nil {
			return err
		}
		return healthcheck(ctx, ls, stdout)
	}

	d, err := db.Open(ctx, db.FromConfig(c))
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer d.Close()

	ls, err := listeners(ctx, o, c, d, log)
	if err != nil {
		return err
	}

	var brokerTLS, agentTLS *tls.Config
	var agentHTTP *http.Client
	if o.insecureDev {
		log.Warn("INSECURE DEV MODE: no mTLS to broker/agent")
		for _, u := range []string{c.App.BrokerURL, c.App.AgentURL} {
			if u != "" && u != "none" && !strings.HasPrefix(u, "http://") {
				return fmt.Errorf("--insecure-dev needs http:// internal URLs, got %s", u)
			}
		}
	} else {
		for _, u := range []string{c.App.BrokerURL, c.App.AgentURL} {
			if strings.HasPrefix(u, "http://") {
				return fmt.Errorf("%s: plain http to internal services requires --insecure-dev", u)
			}
		}
		rot, err := internalTLS(c, log)
		if err != nil {
			return fmt.Errorf("app certificate: %w", err)
		}
		go rot.Run(ctx)
		brokerTLS = rot.ClientTLSConfig(pki.IdentityBroker)
		agentTLS = rot.ClientTLSConfig(pki.IdentityAgent)
		agentHTTP = rot.HTTPClient(pki.IdentityAgent)
	}

	bc, err := brokerclient.New(c.App.BrokerURL, brokerTLS, brokerclient.Options{Logger: log})
	if err != nil {
		return err
	}
	var ac *agentclient.Client
	if c.App.AgentURL != "" && c.App.AgentURL != "none" {
		if ac, err = agentclient.New(c.App.AgentURL, agentTLS, nil); err != nil {
			return err
		}
	}

	var srvAtomic atomic.Pointer[server.Server] // read by the health monitor
	wo := wiring.Options{Config: c, DB: d, Logger: log, Version: obs.Version, Broker: bc, Agent: ac,
		ListenerIssues: func() []string {
			if sv := srvAtomic.Load(); sv != nil {
				return sv.ListenerIssues()
			}
			return nil
		}}
	if ac != nil {
		wo.AgentURL, wo.AgentHTTP = c.App.AgentURL, agentHTTP
		if agentHTTP == nil { // insecure dev: plain HTTP
			wo.AgentHTTP = &http.Client{}
		}
	}
	app, err := wiring.Build(ctx, wo)
	if err != nil {
		return err
	}
	acmeMgr, providers := setupACME(ctx, c, d, ls, log)
	var srvRef *server.Server
	srv, err := server.New(server.Config{Listeners: ls, StateDir: c.StateDir, Logger: log, Providers: providers,
		OnStarted: func() {
			go app.AttachServer(ctx, srvRef, ls)
			if _, err := obs.SdNotify(obs.SdReady); err != nil {
				log.Warn("sd_notify READY", "err", err)
			}
			log.Info("csd-app ready", "version", obs.Version, "listeners", len(ls))
		}}, updatewire.ChallengeMiddleware(acmeMgr, app.Handler))
	if err != nil {
		_ = app.Close(context.Background())
		return err
	}

	srvRef = srv
	srvAtomic.Store(srv)
	bg, cancelBG := context.WithCancel(ctx)
	defer cancelBG()
	app.Start(bg)
	go obs.RunWatchdog(bg, log, liveness(app.Handler, d))
	if acmeMgr != nil {
		go func() { _ = acmeMgr.Run(bg) }()
	}
	if ac != nil && len(ls) > 0 {
		// Opt-in (roaming serve_ui): also serve on the Wi-Fi fallback AP address.
		go wiring.ReconcileFallbackAP(bg, app.Services.Network, srv, ls[0], 15*time.Second, log)
	}

	log.Info("csd-app starting", "version", obs.Version, "broker", c.App.BrokerURL, "agent", c.App.AgentURL)
	err = srv.Run(ctx)
	_, _ = obs.SdNotify(obs.SdStopping)
	cancelBG()
	sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	err = errors.Join(err, app.Close(sctx))
	log.Info("csd-app stopped")
	return err
}

// setupACME builds the ACME manager when it is enabled in the settings and
// returns TLS providers for tls=acme listeners. Errors are logged and ACME
// is skipped (startup never fails on ACME); acme listeners then fall back
// to the self-signed certificate.
func setupACME(ctx context.Context, c *config.Config, d *db.DB, ls []server.Listener, log *slog.Logger) (*acme.Manager, map[string]server.TLSProvider) {
	var acmeLs []int
	plain80 := false
	for i, l := range ls {
		if l.TLS == server.TLSACME {
			acmeLs = append(acmeLs, i)
		}
		if _, p, _ := net.SplitHostPort(l.Address); p == "80" && l.TLS == server.TLSPlain {
			plain80 = true
		}
	}
	deps := updatewire.ACMEDeps{StateDir: c.StateDir, Settings: d.Settings(), Logger: log}
	if len(acmeLs) > 0 && !plain80 {
		// A wildcard listener only opens a wildcard :80 challenge listener
		// when the operator allowed any-address binds on it.
		if host, _, err := net.SplitHostPort(ls[acmeLs[0]].Address); err == nil && (!server.IsWildcard(host) || ls[acmeLs[0]].AllowAny) {
			deps.HTTPAddr = net.JoinHostPort(host, "80")
		}
	}
	m, factory, err := updatewire.NewACME(deps)
	if err != nil {
		log.Warn("ACME disabled", "err", err)
		m = nil
	}
	providers := map[string]server.TLSProvider{}
	for _, i := range acmeLs {
		if m != nil {
			if p := factory(ls[i].Address); p != nil {
				providers[ls[i].Address] = p
				continue
			}
		}
		log.Warn("ACME not configured; serving the self-signed certificate", "address", ls[i].Address)
		ls[i].TLS = server.TLSSelfSigned
	}
	_ = ctx
	return m, providers
}

// liveness checks the in-process HTTP stack (/healthz) and the database.
func liveness(h http.Handler, d *db.DB) func(context.Context) error {
	return func(ctx context.Context) error {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		if w.Code != http.StatusOK {
			return fmt.Errorf("healthz: %d", w.Code)
		}
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return d.Ping(ctx)
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "csd-app:", err)
		os.Exit(1)
	}
}
