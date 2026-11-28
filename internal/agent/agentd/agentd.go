package agentd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/events"
	"github.com/perrosenlind/consoleserver/internal/agent/health"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc"
	"github.com/perrosenlind/consoleserver/internal/agent/portmgr"
	"github.com/perrosenlind/consoleserver/internal/agent/ptyhost"
	"github.com/perrosenlind/consoleserver/internal/agent/serialport"
	"github.com/perrosenlind/consoleserver/internal/agent/server"
	"github.com/perrosenlind/consoleserver/internal/agent/system"
	"github.com/perrosenlind/consoleserver/internal/agent/usb"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/obs"
	"github.com/perrosenlind/consoleserver/internal/pki"
)

// Hooks are test seams. The zero value means production behaviour.
type Hooks struct {
	// Opener opens serial devices (nil: serialport.Open).
	Opener portmgr.Opener
	// Uevents overrides the USB hotplug source (nil: netlink on Linux).
	Uevents func(ctx context.Context) (<-chan struct{}, error)
	// NetDeps overrides the network-service OS seams (nil fields: real).
	NetDeps netsvc.Deps
	// SystemDeps overrides the system-service OS seams (nil fields: real).
	SystemDeps system.Deps
	// RunAsCurrentUser starts local shells as the current user (tests).
	RunAsCurrentUser bool
	// Ready is called with the bound address once serving.
	Ready func(addr string)
	// ListenRetry bounds retrying a not-yet-available listen address
	// (default 60s).
	ListenRetry time.Duration
}

// Main runs csd-agent with args and returns the process exit code.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	s, err := Parse(args, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "csd-agent:", err)
		return 2
	}
	if s.ShowVersion {
		fmt.Fprintln(stdout, "csd-agent", obs.Version)
		return 0
	}
	if s.Healthcheck {
		return Healthcheck(ctx, s, stdout)
	}
	if err := Run(ctx, s, stderr, Hooks{}); err != nil {
		fmt.Fprintln(stderr, "csd-agent:", err)
		return 1
	}
	return 0
}

// Matrix is the agent authorization matrix: pki.AgentMatrix plus the agent
// identity on /agent/v1/health (for --healthcheck with the agent's own
// certificate) and /agent/v1/storage for app (storage mounts). Per-action
// limits inside /agent/v1/system and /agent/v1/storage come from
// SystemActions.
func Matrix() pki.Matrix {
	m := pki.AgentMatrix()
	for i := range m {
		if m[i].Prefix == "/agent/v1/health" {
			m[i].Identities = append(slices.Clone(m[i].Identities), pki.IdentityAgent)
		}
	}
	return append(m, pki.Rule{Prefix: "/agent/v1/storage", Identities: []string{pki.IdentityApp}})
}

// netAuthorizer allows network/services/pcap calls from the app identity
// (the path matrix already restricts these prefixes; this is the per-action
// guard netsvc requires).
func netAuthorizer(insecure bool) netsvc.Authorizer {
	return httpAuthorizer(func(r *http.Request, _ string) error {
		if insecure {
			return nil
		}
		if id, ok := pki.IdentityFromContext(r.Context()); ok && id == pki.IdentityApp {
			return nil
		}
		return contracts.Errf(contracts.ErrForbidden, "network services require the app identity")
	})
}

// SystemActions is the identity -> action table for the system/storage
// endpoints: system.IdentityActions plus csdctl (status, updates, rollback,
// unit restarts; no power or package upgrades).
func SystemActions() map[string][]string {
	m := map[string][]string{}
	for id, acts := range system.IdentityActions {
		m[id] = slices.Clone(acts)
	}
	m[pki.IdentityCSDCtl] = []string{system.ActionSystemRead, system.ActionSystemWrite, system.ActionUpdate,
		system.ActionRollback}
	return m
}

// systemAuthorizer checks SystemActions against the pki identity.
func systemAuthorizer(insecure bool) netsvc.Authorizer {
	table := SystemActions()
	return httpAuthorizer(func(r *http.Request, action string) error {
		if insecure {
			return nil
		}
		id, ok := pki.IdentityFromContext(r.Context())
		if !ok {
			return contracts.Errf(contracts.ErrForbidden, "client identity required")
		}
		if slices.Contains(table[id], action) {
			return nil
		}
		return contracts.Errf(contracts.ErrForbidden, "identity "+id+" may not perform "+action)
	})
}

type httpAuthorizer func(r *http.Request, action string) error

func (f httpAuthorizer) Allow(r *http.Request, action string) error { return f(r, action) }

// tlsMaterial is the agent's server-side TLS state.
type tlsMaterial struct {
	server *tls.Config
	rot    *pki.Rotator // nil in manual / insecure mode
	ca     *pki.CA      // nil when the CA is not on this host
}

func setupTLS(s *Settings, log *slog.Logger) (*tlsMaterial, error) {
	if s.InsecureDev {
		return &tlsMaterial{}, nil
	}
	ca, caErr := pki.LoadCA(s.StateDir)
	if caErr != nil {
		ca = nil
	}
	if s.ManualTLS() {
		cfg, err := manualServerTLS(s.TLSCert, s.TLSKey, s.ClientCA)
		if err != nil {
			return nil, err
		}
		if ca == nil {
			log.Warn("internal CA not found; /agent/v1/pki/renew and /crl are unavailable", "err", caErr)
		}
		return &tlsMaterial{server: cfg, ca: ca}, nil
	}
	if ca == nil {
		return nil, fmt.Errorf("internal CA: %w (initialise with: csdctl pki init --state-dir %s)", caErr, s.StateDir)
	}
	if _, err := ca.CurrentCRL(); err != nil {
		log.Warn("cannot refresh CRL", "err", err)
	}
	// ADR-017: before loading its own certificate, the agent (which owns the
	// CA) re-issues every component certificate that is expired, not yet
	// valid or about to expire; components reload them from disk.
	reissue(ca, log)
	rot, err := pki.NewRotator(pki.RotatorOptions{StateDir: s.StateDir, Component: pki.IdentityAgent,
		Renew: pki.LocalRenewer(ca, pki.IssueOptions{}), Logger: log.With("sub", "pki")})
	if err != nil {
		return nil, fmt.Errorf("agent certificate: %w (issue with: csdctl pki issue agent)", err)
	}
	return &tlsMaterial{server: rot.ServerTLSConfig(), rot: rot, ca: ca}, nil
}

// manualServerTLS is the compatibility --tls-cert/--tls-key/--client-ca mode.
func manualServerTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server cert: %w", err)
	}
	pool, err := loadPool(caFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}, nil
}

func loadPool(caFile string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("CA bundle: no certificates found")
	}
	return pool, nil
}

// usbService adapts the monitor + identifier to server.USB.
type usbService struct {
	mon *usb.Monitor
	id  *usb.Identifier
}

func (u usbService) Topology() contracts.USBNode { return u.mon.Topology() }
func (u usbService) CheckIdentify(path string) error {
	_, err := u.id.Check(path)
	return err
}
func (u usbService) Identify(ctx context.Context, path string, d time.Duration) error {
	return u.id.Identify(ctx, path, d)
}

// agentHealth serves the obs.Health report through the server.Health seam.
type agentHealth struct {
	h  *obs.Health
	hc *health.Collector
}

func (a agentHealth) Status() (string, map[string]string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rep := a.h.Report(ctx)
	return rep.Status, rep.Checks
}

func (a agentHealth) Latest() health.Snapshot { return a.hc.Latest() }

// hostCheck maps the collector's conditions (undervoltage, throttling ...)
// to a degraded check.
func hostCheck(hc *health.Collector) obs.CheckFunc {
	return func(context.Context) error {
		st, checks := hc.Status()
		if st == "ok" {
			return nil
		}
		var active []string
		for k, v := range checks {
			if v == "active" {
				active = append(active, k)
			}
		}
		slices.Sort(active)
		return obs.Degraded(fmt.Errorf("host conditions: %v", active))
	}
}

// certCheck reports an expired certificate, or one past 2/3 of its
// lifetime (renewal overdue), as degraded. It never reports failing: the
// watchdog must not restart the agent (dropping every console) over a
// certificate or clock problem a restart cannot fix (ADR-017).
func certCheck(rot *pki.Rotator) obs.CheckFunc {
	return func(context.Context) error {
		leaf := rot.Leaf()
		now := time.Now()
		switch {
		case now.After(leaf.NotAfter):
			return obs.Degraded(fmt.Errorf("certificate expired at %s", leaf.NotAfter.Format(time.RFC3339))) // never fail liveness: a restart cannot fix a clock or expiry problem (ADR-017)
		case rot.NeedsRenewal():
			return obs.Degraded(fmt.Errorf("certificate renewal due (expires %s)", leaf.NotAfter.Format(time.RFC3339)))
		}
		return nil
	}
}

// listenerCheck verifies the API listener still accepts connections. With
// clientTLS it completes a real mTLS handshake (with the agent's own
// certificate): a bare TCP connect to the TLS port makes the HTTP server log
// "TLS handshake error ... EOF" on every health evaluation.
func listenerCheck(addr string, clientTLS func() *tls.Config) obs.CheckFunc {
	return func(ctx context.Context) error {
		if clientTLS != nil {
			d := tls.Dialer{Config: clientTLS()}
			c, err := d.DialContext(ctx, "tcp", dialAddr(addr))
			if err != nil {
				return err
			}
			return c.Close()
		}
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", dialAddr(addr))
		if err != nil {
			return err
		}
		return c.Close()
	}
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

// Run starts the agent and blocks until ctx is done.
func Run(ctx context.Context, s *Settings, stderr io.Writer, hk Hooks) error {
	log, err := obs.NewLogger(stderr, "agent", s.LogLevel)
	if err != nil {
		return err
	}
	tm, err := setupTLS(s, log)
	if err != nil {
		return err
	}
	if s.InsecureDev {
		for range 3 {
			log.Warn("INSECURE DEV MODE: plain HTTP, NO authentication or authorization. Never use in production.", "listen", s.Listen)
		}
	}

	evlog := events.New(events.DefaultCapacity)
	emit := func(typ, key string, data map[string]any) { evlog.Emit(typ, key, data) }
	opener := hk.Opener
	if opener == nil {
		opener = func(dev string, st contracts.SerialSettings) (portmgr.Conn, error) { return serialport.Open(dev, st) }
	}
	scanner := &usb.Scanner{SysRoot: s.SysfsRoot, DevRoot: s.DevRoot, IncludePlatform: s.IncludePlatform}
	mon := &usb.Monitor{Scanner: scanner, Emit: emit, Rescan: s.Rescan, Logger: log.With("sub", "usb"), Uevents: hk.Uevents}
	ports := portmgr.New(portmgr.Options{
		Opener: opener, Resolver: mon.Resolve, Lister: mon.PortInfos, OnEvent: emit,
		Logger: log.With("sub", "ports"), RingSize: s.RingSize,
	})
	mon.OnChange = func([]usb.Adapter) { ports.KickAll() }
	ident := &usb.Identifier{Scanner: scanner, Adapters: mon.Adapters, OnStart: mon.IdentifyStart, OnEnd: mon.IdentifyEnd}
	hc := &health.Collector{ProcRoot: s.ProcRoot, SysRoot: s.SysfsRoot, StoragePaths: s.StoragePaths,
		Emit: emit, Logger: log.With("sub", "health")}
	ptys := ptyhost.New(ptyhost.Config{User: s.ShellUser, AllowRoot: s.AllowRootShell, RingSize: s.RingSize,
		RunAsCurrentUser: hk.RunAsCurrentUser}, ports, log.With("sub", "pty"))

	bg, cancelBG := context.WithCancel(ctx)
	defer cancelBG()

	var nsvc *netsvc.Service
	if s.NetworkServices {
		nsvc, err = netsvc.New(netsvc.Config{StateDir: s.StateDir, RunDir: s.RunDir, ManagementInterfaces: s.ManagementInterfaces,
			ListenAddrs: s.ListenAddrs, Log: log.With("sub", "netsvc")}, hk.NetDeps)
		if err != nil {
			return fmt.Errorf("network services: %w", err)
		}
	}

	sysCfg := system.Config{StateDir: s.StateDir, CredDir: filepath.Join(s.RunDir, "mnt"), Log: log.With("sub", "system")}
	if u, err := user.Lookup("csd"); err == nil {
		sysCfg.Owner = "csd:csd"
		sysCfg.OwnerUID, _ = strconv.Atoi(u.Uid)
		sysCfg.OwnerGID, _ = strconv.Atoi(u.Gid)
	}
	sysSvc, err := system.New(sysCfg, hk.SystemDeps)
	if err != nil {
		return fmt.Errorf("system service: %w", err)
	}
	defer sysSvc.Close()

	hl := obs.NewHealth("agent", 2*time.Second)
	_ = hl.Register("host", hostCheck(hc))
	if tm.rot != nil {
		_ = hl.Register("certificate", certCheck(tm.rot))
	}

	register := func(mux *http.ServeMux) {
		if tm.ca != nil {
			mux.Handle(pki.RenewPath, pki.RenewHandler(tm.ca, pki.IssueOptions{}))
			mux.Handle(pki.CRLURLPath, pki.CRLHandler(tm.ca))
			pki.RegisterAdmin(mux, tm.ca) // pki/issue, revoke, certs, ca: csdctl only
		}
		if nsvc != nil {
			nsvc.Register(mux, netAuthorizer(s.InsecureDev))
		}
		sysSvc.Register(mux, systemAuthorizer(s.InsecureDev))
	}
	var mw func(http.Handler) http.Handler
	if !s.InsecureDev {
		m := Matrix()
		mw = func(h http.Handler) http.Handler { return pki.Authorize(m, h) }
	}
	srv := server.New(server.Options{
		Ports: ports, Events: evlog, USB: usbService{mon, ident}, PTY: ptys, Health: agentHealth{hl, hc},
		TLS: tm.server, Middleware: mw, Register: register, Logger: log.With("sub", "http"), Version: obs.Version,
		MaxStreams: s.MaxStreams,
	})

	retry := hk.ListenRetry
	if retry <= 0 {
		retry = 60 * time.Second
	}
	ln, err := obs.Listen(ctx, s.Listen, retry)
	if err != nil {
		return err
	}
	addr := ln.Addr().String()
	var probeTLS func() *tls.Config
	if tm.rot != nil {
		probeTLS = func() *tls.Config { return tm.rot.ClientTLSConfig(pki.IdentityAgent) }
	}
	_ = hl.Register("api", listenerCheck(addr, probeTLS))
	log.Info("csd-agent starting", "listen", addr, "tls", tm.server != nil, "ring_size", s.RingSize,
		"config", s.Config.Path(), "state_dir", s.StateDir, "network_services", nsvc != nil)

	var wg sync.WaitGroup
	wg.Go(func() { _ = mon.Run(bg) })
	wg.Go(func() { hc.Run(bg, s.HealthEvery) })
	if tm.rot != nil {
		wg.Go(func() { tm.rot.Run(bg) })
	}
	if tm.ca != nil {
		wg.Go(func() { refreshCRL(bg, tm.ca, time.Hour, log) })
	}
	if nsvc != nil {
		rep, err := nsvc.Start(ctx)
		if err != nil {
			log.Error("network services restore incomplete", "err", err)
		}
		log.Info("network services started", "management", rep.Management, "reverted", rep.Reverted)
		_ = hl.Register("netsvc", func(context.Context) error { return nil })
		wg.Go(func() { drainSyslog(bg, nsvc) })
	}
	if rep, err := sysSvc.Start(ctx); err != nil {
		log.Error("system service start incomplete", "err", err)
	} else {
		log.Info("system service started", "resumed_jobs", rep.ResumedJobs, "restoring_mounts", rep.RestoringMounts, "pending_commit", rep.PendingCommit)
	}
	wg.Go(func() { obs.RunWatchdog(bg, log, obs.HealthAlive(hl)) })

	if _, err := obs.SdNotify(obs.SdReady); err != nil {
		log.Warn("sd_notify READY failed", "err", err)
	}
	if hk.Ready != nil {
		hk.Ready(addr)
	}
	err = srv.Serve(ctx, ln)
	_, _ = obs.SdNotify(obs.SdStopping)
	cancelBG()
	wg.Wait()
	if nsvc != nil {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		nsvc.Close(cctx)
		cancel()
	}
	ports.CloseAll()
	log.Info("csd-agent stopped")
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, os.ErrClosed) {
		err = nil
	}
	return err
}

// drainSyslog keeps the syslog receiver's bounded Out() channel drained so
// it does not count every message as dropped. Messages remain available to
// consumers through the receiver's ring and its long-poll endpoint
// (GET /agent/v1/services/syslog/messages).
func drainSyslog(ctx context.Context, n *netsvc.Service) {
	out := n.Syslog.Out()
	for {
		select {
		case <-ctx.Done():
			return
		case <-out:
		}
	}
}

// refreshCRL keeps <state>/pki/crl.pem fresh for local readers (CurrentCRL
// regenerates it past half its validity).
func refreshCRL(ctx context.Context, ca *pki.CA, every time.Duration, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := ca.CurrentCRL(); err != nil {
				log.Warn("CRL refresh failed", "err", err)
			}
			reissue(ca, log) // a clock step (NTP after a cold boot) can invalidate certificates
		}
	}
}

// reissue re-issues stale component certificates and logs the result.
func reissue(ca *pki.CA, log *slog.Logger) {
	done, err := ca.ReissueStale(pki.DefaultReissueWithin)
	for _, r := range done {
		log.Warn("pki: re-issued component certificate", "event", "pki.reissued", "component", r.Component, "reason", r.Reason,
			"serial", r.Serial, "not_after", r.NotAfter)
	}
	if err != nil {
		log.Error("pki: re-issuing component certificates failed", "err", err)
	}
}
