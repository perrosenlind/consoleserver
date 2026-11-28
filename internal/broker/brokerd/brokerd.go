package brokerd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/broker/adapters"
	"github.com/perrosenlind/consoleserver/internal/broker/api"
	"github.com/perrosenlind/consoleserver/internal/broker/backend/agentclient"
	"github.com/perrosenlind/consoleserver/internal/broker/logwriter"
	"github.com/perrosenlind/consoleserver/internal/broker/netterm"
	"github.com/perrosenlind/consoleserver/internal/broker/policy"
	"github.com/perrosenlind/consoleserver/internal/broker/session"
	"github.com/perrosenlind/consoleserver/internal/broker/sol"
	"github.com/perrosenlind/consoleserver/internal/broker/store"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
	"github.com/perrosenlind/consoleserver/internal/obs"
)

// SOLSettingKey is the DB settings key holding additional Serial-over-IP
// listeners ([]SOLSpec JSON), written by the app.
const SOLSettingKey = "broker.serial_over_ip"

// Hooks are test seams; the zero value is production behaviour.
type Hooks struct {
	Ready          func(addr string)
	ReconcileEvery time.Duration // background-logging/restore reconcile (default 15s)
	SyncWait       time.Duration // agent event long-poll wait (default 20s)
	ListenRetry    time.Duration // retry for a not-yet-available address (default 60s)
	NetDial        netterm.DialFunc
}

// Main runs csd-broker with args and returns the process exit code.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	s, err := Parse(args, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "csd-broker:", err)
		return 2
	}
	if s.ShowVersion {
		fmt.Fprintln(stdout, "csd-broker", obs.Version)
		return 0
	}
	if s.Healthcheck {
		return Healthcheck(ctx, s, stdout)
	}
	if err := Run(ctx, s, stderr, Hooks{}); err != nil {
		fmt.Fprintln(stderr, "csd-broker:", err)
		return 1
	}
	return 0
}

// eventSink writes risk audit events to the store through a bounded queue.
type eventSink struct {
	ch      chan contracts.Event
	st      store.Store
	log     *slog.Logger
	dropped uint64
	mu      sync.Mutex
}

func (e *eventSink) Emit(ev contracts.Event) {
	select {
	case e.ch <- ev:
	default:
		e.mu.Lock()
		e.dropped++
		e.mu.Unlock()
	}
}

func (e *eventSink) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-e.ch:
			wctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := e.st.AppendEvent(wctx, ev); err != nil {
				e.log.Warn("risk event not stored", "type", ev.Type, "err", err)
			}
			cancel()
		}
	}
}

var _ risk.EventSink = (*eventSink)(nil)

// reconciler keeps the sessions required without clients (§79) alive:
// background-logging adapters and Serial-over-IP adapters, and retries
// restoring sessions persisted at the last stop.
type reconciler struct {
	mgr   *session.Manager
	db    *db.DB
	log   *slog.Logger
	extra func() []string // adapter targets that always need a session (SoIP)
}

func (r *reconciler) apply(ctx context.Context, all []contracts.Adapter) {
	for _, a := range all {
		info := adapters.Info(a)
		r.mgr.UpdateAdapter(info)
		if a.BackgroundLog && a.State == contracts.AdapterPresent {
			if _, ok := r.mgr.SerialSessionFor(a.ID); !ok {
				if _, err := r.mgr.EnsureSerial(ctx, a.ID); err != nil {
					r.log.Warn("background-logging session not opened", "adapter", a.ID, "name", a.Name, "err", err)
				} else {
					r.log.Info("background-logging session opened", "adapter", a.ID, "name", a.Name)
				}
			}
		}
	}
}

func (r *reconciler) tick(ctx context.Context) {
	if _, err := r.mgr.Restore(ctx); err != nil {
		r.log.Warn("session restore failed", "err", err)
	}
	if r.extra != nil {
		for _, target := range r.extra() {
			if _, err := r.mgr.EnsureSerial(ctx, target); err != nil {
				r.log.Debug("serial-over-IP session not available", "adapter", target, "err", err)
			}
		}
	}
	all, err := r.db.Adapters().List(ctx, db.AdapterFilter{})
	if err != nil {
		r.log.Warn("adapter list failed", "err", err)
		return
	}
	r.apply(ctx, all)
}

// solSpecs merges config and DB listener specs (DB entries for the same
// address replace config ones) and drops invalid or disabled ones.
func solSpecs(ctx context.Context, d *db.DB, cfg []SOLSpec, log *slog.Logger) []SOLSpec {
	byAddr := map[string]SOLSpec{}
	var order []string
	add := func(sp SOLSpec, src string) {
		if err := sp.Validate(); err != nil {
			log.Warn("serial-over-IP listener ignored", "source", src, "adapter", sp.Adapter, "err", err)
			return
		}
		if _, ok := byAddr[sp.Address]; !ok {
			order = append(order, sp.Address)
		}
		byAddr[sp.Address] = sp
	}
	for _, sp := range cfg {
		add(sp, "config")
	}
	var fromDB []SOLSpec
	if err := d.Settings().Get(ctx, SOLSettingKey, &fromDB); err != nil && !db.IsNotFound(err) {
		log.Warn("serial-over-IP settings unreadable", "err", err)
	}
	for _, sp := range fromDB {
		add(sp, "db")
	}
	var out []SOLSpec
	for _, a := range order {
		if sp := byAddr[a]; sp.On() {
			out = append(out, sp)
		}
	}
	return out
}

// Run starts the broker and blocks until ctx is cancelled.
func Run(ctx context.Context, s *Settings, stderr io.Writer, hk Hooks) error {
	log, err := obs.NewLogger(stderr, "broker", s.LogLevel)
	if err != nil {
		return err
	}
	tm, err := setupTLS(s, log)
	if err != nil {
		return err
	}
	if s.InsecureDev {
		log.Warn("running WITHOUT mTLS (--insecure-dev); development only")
	}

	cfg := *s.Config
	cfg.StateDir = s.StateDir
	database, err := db.Open(ctx, db.FromConfig(&cfg))
	if err != nil {
		return err
	}
	defer database.Close()
	st := store.NewDB(database)

	agent, err := agentclient.New(s.AgentURL, tm.agent)
	if err != nil {
		return err
	}
	hostKeys, err := netterm.NewTOFU(s.KnownHosts)
	if err != nil {
		return fmt.Errorf("known_hosts: %w", err)
	}
	reg, err := vendor.Load(vendor.Options{Logger: log.With("sub", "vendor")})
	if err != nil {
		log.Warn("vendor profiles unavailable; no vendor default rules", "err", err)
		reg = nil
	}

	bg, cancelBG := context.WithCancel(context.Background())
	defer cancelBG()
	var wg sync.WaitGroup
	sink := &eventSink{ch: make(chan contracts.Event, 256), st: st, log: log}
	wg.Go(func() { sink.run(bg) })

	var mgr *session.Manager
	pol := policy.New(policy.Config{DB: database, Vendors: reg, Events: sink, Logger: log,
		Session: func(id string) (policy.SessionRef, bool) {
			sess, err := mgr.GetSession(context.Background(), id)
			return policy.SessionRef{Kind: sess.Kind, Target: sess.Target}, err == nil
		},
		Resubmit: func(id string, req contracts.TXRequest) {
			go func() {
				rctx, cancel := context.WithTimeout(bg, 30*time.Second)
				defer cancel()
				if err := mgr.Send(rctx, id, req); err != nil {
					log.Warn("approved input not sent", "session", id, "err", err)
				}
			}()
		}})
	defer pol.Close()
	if n, err := pol.LoadApprovals(ctx); err != nil {
		log.Warn("persisted approvals not restored", "err", err)
	} else if n > 0 {
		log.Info("pending approvals restored", "count", n)
	}
	if _, err := pol.Reload(ctx); err != nil {
		log.Error("policy not loaded; automation input refused until POST /broker/v1/policy/reload succeeds", "err", err)
	}

	nd := &netDialer{db: database, hostKeys: hostKeys, log: log, dial: hk.NetDial}
	logDir := filepath.Join(s.StateDir, "logs")
	mgr = session.New(session.Config{
		Backend: agent, Store: st, Adapters: adapters.Resolver{DB: database},
		NetDial: nd.Dial, NetLogKey: nd.LogKey, Filters: []session.TXFilter{pol}, TXView: pol.ViewRedactor(),
		OnRX: pol.ObserveRX, OnClosed: pol.Forget,
		RingBytes: s.RingBytes, LockTTL: s.LockTTL, MaxSessions: s.MaxSessions,
		Logs: func(sid, key string, over func(uint64)) (session.LogSink, error) {
			return logwriter.New(logwriter.Options{Dir: logDir, LogKey: key, SessionID: sid, OnOverflow: over, Redactor: pol.Redactor(), Logger: log})
		},
		Logger: log,
	})
	shutdownMgr := func() {
		sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := mgr.Shutdown(sctx); err != nil {
			log.Warn("session shutdown incomplete", "err", err)
		}
	}
	if ids, err := mgr.Restore(ctx); err != nil {
		log.Warn("session restore failed", "err", err)
	} else if len(ids) > 0 {
		log.Info("sessions restored", "count", len(ids))
	}

	rec := &reconciler{mgr: mgr, db: database, log: log}
	hot := &adapters.Sync{DB: database, Agent: agent, OnChange: rec.apply, Logger: log.With("sub", "adapters"), Wait: hk.SyncWait}
	every := hk.ReconcileEvery
	if every <= 0 {
		every = 15 * time.Second
	}

	// Serial-over-IP listeners.
	specs := solSpecs(ctx, database, s.SOL, log)
	solCtx, solCancel := context.WithCancel(bg)
	var solWG sync.WaitGroup
	for _, spec := range specs {
		srv, err := sol.New(mgr, sol.Config{Protocol: sol.Protocol(spec.Protocol), Addr: spec.Address, MaxClients: spec.MaxClients,
			LockTTL: s.LockTTL, Logger: log,
			Session: func(ctx context.Context) (string, error) {
				sess, err := mgr.EnsureSerial(ctx, spec.Adapter)
				return sess.ID, err
			}})
		if err != nil {
			log.Error("serial-over-IP listener not started", "adapter", spec.Adapter, "addr", spec.Address, "err", err)
			continue
		}
		solWG.Go(func() {
			if err := srv.ListenAndServe(solCtx); err != nil {
				log.Error("serial-over-IP listener failed", "adapter", spec.Adapter, "addr", spec.Address, "err", err)
			}
		})
		log.Info("serial-over-IP listener", "adapter", spec.Adapter, "protocol", spec.Protocol, "addr", spec.Address)
	}
	rec.extra = func() []string {
		out := make([]string, 0, len(specs))
		for _, sp := range specs {
			out = append(out, sp.Adapter)
		}
		return out
	}

	health := obs.NewHealth("broker", 2*time.Second)
	_ = health.Register("db", database.Ping)
	_ = health.Register("agent", func(ctx context.Context) error {
		if _, err := agent.Health(ctx); err != nil {
			return obs.Degraded(err) // the broker keeps sessions while the agent restarts
		}
		return nil
	})
	_ = health.Register("policy", func(context.Context) error {
		if !pol.Loaded() {
			return obs.Degraded(errors.New("policy not loaded"))
		}
		return nil
	})
	if tm.rot != nil {
		_ = health.Register("certificate", func(context.Context) error {
			leaf := tm.rot.Leaf()
			if time.Now().After(leaf.NotAfter) {
				return obs.Degraded(fmt.Errorf("certificate expired at %s", leaf.NotAfter.Format(time.RFC3339))) // never fail liveness: a restart cannot fix a clock or expiry problem (ADR-017)
			}
			if tm.rot.NeedsRenewal() {
				return obs.Degraded(errors.New("certificate renewal due"))
			}
			return nil
		})
	}
	var authz api.Authorizer
	if !s.InsecureDev {
		authz = authorizer(Matrix())
	}
	srv := api.New(mgr, api.Options{Authorizer: authz, TLS: tm.server, Version: obs.Version, Logger: log,
		Logs: &api.LogExporter{Dir: logDir, Lookup: mgr.SessionRecord},
		Register: func(mux *http.ServeMux) {
			pol.Register(mux)
			registerBaud(mux, baudHandler(mgr, database, s.LockTTL))
		},
		Health: func(ctx context.Context) contracts.Health { return health.Report(ctx) },
	})

	retry := hk.ListenRetry
	if retry <= 0 {
		retry = 60 * time.Second
	}
	ln, err := obs.Listen(ctx, s.Listen, retry)
	if err != nil {
		solCancel()
		solWG.Wait()
		shutdownMgr()
		cancelBG()
		wg.Wait()
		return err
	}
	addr := ln.Addr().String()
	_ = health.Register("api", func(ctx context.Context) error {
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", dialAddr(addr))
		if err != nil {
			return err
		}
		return c.Close()
	})
	log.Info("broker listening", "addr", addr, "agent", s.AgentURL, "tls", tm.server != nil, "config", s.Config.Path(),
		"state_dir", s.StateDir, "serial_over_ip", len(specs))

	wg.Go(func() { hot.Run(bg) })
	wg.Go(func() { pol.Run(bg) })
	wg.Go(func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-bg.Done():
				return
			case <-t.C:
				rec.tick(bg)
			}
		}
	})
	if tm.rot != nil {
		wg.Go(func() { tm.rot.Run(bg) })
	}
	wg.Go(func() { obs.RunWatchdog(bg, log, obs.HealthAlive(health)) })
	if _, err := obs.SdNotify(obs.SdReady); err != nil {
		log.Warn("sd_notify READY failed", "err", err)
	}
	if hk.Ready != nil {
		hk.Ready(addr)
	}
	serveErr := srv.Serve(ctx, ln, nil)
	_, _ = obs.SdNotify(obs.SdStopping)

	// Graceful shutdown: listeners, then sessions (flush logs, persist
	// cursors and suspended sessions; serial ports stay open in the agent).
	solCancel()
	solWG.Wait()
	cancelBG()
	wg.Wait()
	shutdownMgr()
	log.Info("broker stopped")
	if serveErr != nil && !errors.Is(serveErr, net.ErrClosed) && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	return nil
}

// dialAddr maps an unspecified listen host to loopback.
func dialAddr(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}
