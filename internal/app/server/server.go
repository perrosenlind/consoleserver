// Package server assembles the csd-app HTTP surface (web UI, /api/v1,
// stream WebSocket, /mcp, /healthz) and binds it only to explicitly
// configured listeners.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
)

// CSP suits the Preact/xterm.js SPA: scripts only from self; inline styles
// are needed by xterm's DOM renderer; same-origin fetch/WebSocket only.
const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; worker-src 'self' blob:; " +
	"object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"

// Handlers are the mounted components. Any nil handler is not mounted
// (WebUI nil serves 404 for /).
type Handlers struct {
	API    http.Handler // /api/v1/
	Stream http.Handler // GET /api/v1/sessions/{id}/stream
	MCP    http.Handler // /mcp
	WebUI  http.Handler // /
	// CACertFile, when set, is served publicly at GET /csd-ca.pem: the local
	// CA that issues the self-signed certificate (tls.go), for clients to
	// trust once (needed for passkeys, ADR-028). It is a public certificate.
	CACertFile string
	// Auth, when set, authenticates requests and enforces the route policy
	// (internal/app/auth, ADR-028) in place of the anonymous
	// authz.Middleware. It runs after the cross-origin checks.
	Auth func(http.Handler) http.Handler
}

// CAPath is the public URL path of the local CA certificate.
const CAPath = "/csd-ca.pem"

// NewHandler builds the root handler with security headers, panic
// recovery and principal resolution.
func NewHandler(h Handlers, log *slog.Logger) http.Handler {
	if log == nil {
		log = slog.Default()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
	})
	if h.CACertFile != "" {
		mux.HandleFunc("GET "+CAPath, func(w http.ResponseWriter, r *http.Request) {
			b, err := os.ReadFile(h.CACertFile)
			if err != nil {
				http.Error(w, "no local CA (the self-signed certificate is not in use)", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/x-pem-file")
			w.Header().Set("Content-Disposition", `attachment; filename="csd-ca.pem"`)
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(b)
		})
	}
	if h.API != nil {
		mux.Handle("/api/v1/", h.API)
	}
	if h.Stream != nil {
		mux.Handle("GET /api/v1/sessions/{id}/stream", h.Stream)
	}
	if h.MCP != nil {
		mux.Handle("/mcp", h.MCP)
	}
	if h.WebUI != nil {
		mux.Handle("/", h.WebUI)
	}
	principal := authz.Middleware
	if h.Auth != nil {
		principal = h.Auth
	}
	return recoverer(log, securityHeaders(crossOrigin(principal(mux))))
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", CSP)
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		hd.Set("Cross-Origin-Resource-Policy", "same-origin")
		hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), usb=(), serial=()")
		if r.TLS != nil {
			hd.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

func recoverer(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				log.Error("http handler panic", "path", r.URL.Path, "panic", rec, "stack", string(debug.Stack()))
				http.Error(w, `{"error":{"code":"internal","message":"internal error"}}`, http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// Config configures the listener set.
type Config struct {
	Listeners       []Listener
	AllowWildcard   bool
	StateDir        string        // self-signed certs go to <StateDir>/app/tls
	ShutdownTimeout time.Duration // default 10s
	Logger          *slog.Logger
	// Providers overrides TLS providers per listener address (tests, ACME).
	Providers map[string]TLSProvider
	// BindRetry keeps retrying binds that fail because the address is not
	// (yet) configured on an interface (EADDRNOTAVAIL), e.g. when csd-app
	// starts before the management interface has its address. Default 30s;
	// negative disables. On Linux IP_FREEBIND is also set.
	BindRetry time.Duration
	// OnStarted is called by Run once every listener is bound (systemd
	// READY=1).
	OnStarted func()
	// AddrCheckInterval is how often the server re-checks that specific
	// listener addresses are still assigned to a local interface and that
	// the self-signed certificate covers the current addresses. Default 30s.
	AddrCheckInterval time.Duration
	// InterfaceAddrs lists the local interface addresses (default
	// net.InterfaceAddrs); overridden by tests.
	InterfaceAddrs func() ([]net.Addr, error)
}

// Server serves one handler on all configured listeners.
type Server struct {
	cfg     Config
	handler http.Handler
	log     *slog.Logger

	mu      sync.Mutex
	servers []*http.Server
	addrs   []net.Addr
	errs    chan error
	cancel  context.CancelFunc
	base    context.Context
	dyn     map[string]*dynListener // runtime listeners (AddListener)

	selfSigned *SelfSigned
	active     []Listener // listeners actually bound (redundant wildcards skipped)

	missMu  sync.Mutex
	missing map[string]bool // configured addresses not on any interface

	connMu   sync.Mutex
	newConns map[net.Conn]struct{} // accepted, no request read yet
}

// trackConn records connections that have not sent a request yet, so a
// shutdown does not wait the stdlib's 5s grace for speculative
// pre-connections (browsers, HTTP client dial races).
func (s *Server) trackConn(c net.Conn, st http.ConnState) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if st == http.StateNew {
		s.newConns[c] = struct{}{}
	} else {
		delete(s.newConns, c)
	}
}

func (s *Server) closeNewConns() {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	for c := range s.newConns {
		_ = c.Close()
		delete(s.newConns, c)
	}
}

// New validates the listeners and prepares TLS providers (generating the
// self-signed certificate if needed). Nothing is bound until Start.
func New(cfg Config, handler http.Handler) (*Server, error) {
	if err := ValidateListeners(cfg.Listeners, cfg.AllowWildcard); err != nil {
		return nil, err
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.ShutdownTimeout <= 0 {
		cfg.ShutdownTimeout = 10 * time.Second
	}
	if cfg.Providers == nil {
		cfg.Providers = map[string]TLSProvider{}
	}
	if cfg.BindRetry == 0 {
		cfg.BindRetry = 30 * time.Second
	}
	if cfg.AddrCheckInterval <= 0 {
		cfg.AddrCheckInterval = 30 * time.Second
	}
	if cfg.InterfaceAddrs == nil {
		cfg.InterfaceAddrs = net.InterfaceAddrs
	}
	s := &Server{cfg: cfg, handler: handler, log: cfg.Logger.With("component", "server"), newConns: map[net.Conn]struct{}{}}
	var selfSigned *SelfSigned
	for _, l := range cfg.Listeners {
		if _, ok := cfg.Providers[l.Address]; ok {
			continue
		}
		switch l.TLS {
		case TLSSelfSigned:
			if selfSigned == nil {
				if cfg.StateDir == "" {
					return nil, errors.New("tls=self-signed requires a state dir")
				}
				var hosts []Listener
				for _, x := range cfg.Listeners {
					if x.TLS == TLSSelfSigned {
						hosts = append(hosts, x)
					}
				}
				selfSigned = &SelfSigned{Dir: filepath.Join(cfg.StateDir, "app", "tls"), Hosts: SANHosts(hosts)}
				gen, err := selfSigned.Load()
				if err != nil {
					return nil, fmt.Errorf("self-signed certificate: %w", err)
				}
				if gen {
					s.log.Info("generated self-signed certificate", "path", selfSigned.CertPath(), "hosts", selfSigned.Hosts)
				}
			}
			cfg.Providers[l.Address] = selfSigned
			s.selfSigned = selfSigned
		case TLSUploaded:
			u := &Uploaded{CertFile: l.CertFile, KeyFile: l.KeyFile}
			if err := u.Load(); err != nil {
				return nil, fmt.Errorf("listener %s: %w", l.Address, err)
			}
			cfg.Providers[l.Address] = u
		case TLSACME:
			return nil, fmt.Errorf("listener %s: tls=acme needs an ACME certificate provider (not configured)", l.Address)
		}
	}
	return s, nil
}

// Start binds every listener (all or nothing) and starts serving.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.servers != nil {
		return errors.New("server already started")
	}
	var lns []net.Listener
	var active []Listener
	for _, l := range s.cfg.Listeners {
		if cover, ok := coveredByWildcard(l, s.cfg.Listeners); ok {
			s.log.Warn("skipping redundant IPv4 wildcard listener: the dual-stack [::] listener on the same port already serves IPv4",
				"address", l.Address, "covered_by", cover.Address)
			continue
		}
		ln, err := s.bind(ctx, l.Address)
		if err != nil {
			for _, o := range lns {
				o.Close()
			}
			return fmt.Errorf("bind %s: %w", l.Address, err)
		}
		lns = append(lns, ln)
		active = append(active, l)
	}
	s.active = active
	base, cancel := context.WithCancel(context.WithoutCancel(ctx))
	s.cancel = cancel
	s.base = base
	s.errs = make(chan error, len(lns))
	for i, ln := range lns {
		l := active[i]
		srv := &http.Server{
			Handler:           serviceFilter(l.Service, s.handler),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    64 << 10,
			BaseContext:       func(net.Listener) context.Context { return base },
			ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
			ConnState:         s.trackConn,
		}
		srv.RegisterOnShutdown(cancel) // ends hijacked WebSockets and long-polls
		if p := s.cfg.Providers[l.Address]; p != nil {
			srv.TLSConfig = ServerTLSConfig(p)
			ln = tls.NewListener(ln, srv.TLSConfig)
			s.log.Info("listening", "address", ln.Addr().String(), "tls", string(l.TLS), "service", l.Service)
		} else {
			s.log.Warn("LISTENING WITHOUT TLS (plain HTTP, loopback only) - do not expose this port", "address", ln.Addr().String(), "service", l.Service)
		}
		s.servers = append(s.servers, srv)
		s.addrs = append(s.addrs, ln.Addr())
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.errs <- fmt.Errorf("serve %s: %w", l.Address, err)
			}
		}()
	}
	s.checkListeners(active)
	go s.monitor(base)
	return nil
}

// Addrs returns the bound addresses (after Start).
func (s *Server) Addrs() []net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]net.Addr(nil), s.addrs...)
}

// Shutdown gracefully stops all listeners.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	servers := append([]*http.Server(nil), s.servers...)
	for _, d := range s.dyn {
		servers = append(servers, d.srv)
	}
	s.dyn = nil
	cancel := s.cancel
	s.mu.Unlock()
	var errs []error
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		// Pre-connections that never send a request would otherwise hold
		// Shutdown for 5s; give in-flight request headers a moment first.
		select {
		case <-time.After(100 * time.Millisecond):
			s.closeNewConns()
		case <-stop:
		}
	}()
	for _, srv := range servers {
		if err := srv.Shutdown(ctx); err != nil {
			errs = append(errs, err)
			_ = srv.Close()
		}
	}
	if cancel != nil {
		cancel()
	}
	return errors.Join(errs...)
}

// Run starts the server, blocks until ctx is done or a listener fails,
// then shuts down gracefully.
func (s *Server) Run(ctx context.Context) error {
	if err := s.Start(ctx); err != nil {
		return err
	}
	if s.cfg.OnStarted != nil {
		s.cfg.OnStarted()
	}
	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-s.errs:
	}
	sctx, cancel := context.WithTimeout(context.Background(), s.cfg.ShutdownTimeout)
	defer cancel()
	return errors.Join(runErr, s.Shutdown(sctx))
}
