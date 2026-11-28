// Package logsapi assembles the stored-log features — log search
// (internal/app/logsearch), replay/export (internal/app/replay) and baud
// detection (internal/bauddetect) — behind one constructor, so the
// integrator only calls New(deps) and mounts Register(mux) and MCPTools().
//
// It provides the adapters those packages need (catalog with device
// mapping, live source over contracts.Broker, bookmark lister over
// api.BookmarkRepo, baud-detect session resolver and settings accepter), the
// web terminal-plus alias routes (which translate the web wire shapes), an
// api.LogExporter backed by replay.Store with broker fallback, and the MCP
// tools search_logs and replay_meta.
package logsapi

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/logsearch"
	"github.com/perrosenlind/consoleserver/internal/app/replay"
	"github.com/perrosenlind/consoleserver/internal/bauddetect"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// AdapterSettingsUpdater persists adapter settings (baud-detect accept).
// api.AdapterRepo satisfies it.
type AdapterSettingsUpdater interface {
	UpdateAdapter(ctx context.Context, id string, p api.AdapterPatch) (contracts.Adapter, error)
}

// Deps are the collaborators. Broker and LogsDir are required.
type Deps struct {
	// Broker is the in-process broker or *brokerclient.Client. If it also
	// implements api.LogExporter it is the fallback for log exports.
	Broker contracts.Broker
	// LogsDir is the session logs root (config.LogsDir()); read-only here.
	LogsDir string
	// Bookmarks backs replay bookmarks and bookmark-bounded exports
	// (optional; without it bookmark ranges are unavailable).
	Bookmarks api.BookmarkRepo
	// Adapters maps owner keys to devices (search device_ids filter) and
	// supplies current settings for baud detection (optional).
	Adapters api.AdapterRepo
	// AdapterSettings persists accepted baud-detect settings (optional;
	// default Adapters).
	AdapterSettings AdapterSettingsUpdater
	// Authz authorizes every request and tool call (default AllowAll).
	Authz  authz.Authorizer
	Logger *slog.Logger

	SearchLimits logsearch.Limits
	ReplayLimits replay.Limits
	// BaudLockTTL is the config-lock lease used during detection (default 30s).
	BaudLockTTL time.Duration
	// BaudMaxRun bounds one detection (default 60s).
	BaudMaxRun time.Duration
	// BaudMaxConcurrent bounds detections running at once (default 2).
	BaudMaxConcurrent int
}

// Service holds the assembled handlers.
type Service struct {
	d        Deps
	log      *slog.Logger
	searcher *logsearch.Searcher
	search   *logsearch.Handler
	store    *replay.Store
	replay   *replay.Handler
	baud     *bauddetect.Handler
	baudMux  *http.ServeMux
	exporter *Exporter
}

// New assembles the service.
func New(d Deps) (*Service, error) {
	if d.Broker == nil {
		return nil, errors.New("logsapi: Broker is required")
	}
	if d.LogsDir == "" {
		return nil, errors.New("logsapi: LogsDir is required")
	}
	if d.Authz == nil {
		d.Authz = authz.AllowAll{}
	}
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.AdapterSettings == nil && d.Adapters != nil {
		d.AdapterSettings = d.Adapters
	}
	s := &Service{d: d, log: d.Logger.With("component", "logsapi")}

	s.searcher = &logsearch.Searcher{
		Dir:     d.LogsDir,
		Catalog: &catalog{dir: d.LogsDir, adapters: d.Adapters},
		Live:    &liveSource{b: d.Broker},
		Limits:  d.SearchLimits,
		Limiter: logsearch.NewLimiter(2),
	}
	s.search = logsearch.NewHandler(s.searcher)
	s.search.ClientKey = clientKey
	s.search.Authorize = func(r *http.Request, action string) error {
		return s.allow(authz.PrincipalOf(r.Context()), action, "logs")
	}

	s.store = &replay.Store{Dir: d.LogsDir, Limits: d.ReplayLimits}
	if d.Bookmarks != nil {
		s.store.Bookmarks = bookmarkLister{repo: d.Bookmarks}
	}
	s.replay = replay.NewHandler(s.store)
	s.replay.Authorize = func(r *http.Request, action, id string) error {
		return s.allow(authz.PrincipalOf(r.Context()), action, "session:"+id)
	}

	s.baud = bauddetect.NewHandler(bauddetect.BrokerOpener{
		Broker: d.Broker, Resolve: s.resolveAdapter, LockTTL: d.BaudLockTTL,
	})
	s.baud.MaxRun = d.BaudMaxRun
	s.baud.MaxConcurrent = d.BaudMaxConcurrent
	s.baud.Principal = func(r *http.Request) contracts.Principal { return authz.PrincipalOf(r.Context()) }
	s.baud.Authorize = func(r *http.Request, action, id string) error {
		return s.allow(authz.PrincipalOf(r.Context()), action, "adapter:"+id)
	}
	if d.AdapterSettings != nil {
		s.baud.Accepter = settingsAccepter{u: d.AdapterSettings, log: s.log}
	}
	s.baudMux = http.NewServeMux()
	s.baud.Register(s.baudMux)

	var fb api.LogExporter
	if le, ok := d.Broker.(api.LogExporter); ok {
		fb = le
	}
	s.exporter = &Exporter{Store: s.store, Fallback: fb}
	return s, nil
}

// Searcher returns the shared searcher (one Limiter for REST and MCP).
func (s *Service) Searcher() *logsearch.Searcher { return s.searcher }

// Store returns the replay store.
func (s *Service) Store() *replay.Store { return s.store }

// LogExporter returns the exporter for api.Deps.Logs.
func (s *Service) LogExporter() *Exporter { return s.exporter }

// Register mounts all routes (implements restx.Routes):
//
//	POST /api/v1/search, GET /api/v1/search/presets          (logsearch)
//	POST /api/v1/logs/search                                  (web alias)
//	GET  /api/v1/replay/{session_id}[/meta|/frames|/export]   (replay)
//	GET  /api/v1/sessions/{id}/replay/meta|frames             (web aliases)
//	POST /api/v1/adapters/{id}/baud-detect                    (bauddetect)
func (s *Service) Register(mux *http.ServeMux) {
	s.search.Register(mux)
	mux.HandleFunc("POST /api/v1/logs/search", s.webSearch)
	s.replay.Register(mux)
	mux.HandleFunc("GET /api/v1/sessions/{id}/replay/meta", s.webMeta)
	mux.HandleFunc("GET /api/v1/sessions/{id}/replay/frames", s.webFrames)
	mux.HandleFunc("POST /api/v1/adapters/{id}/baud-detect", s.baudDetect)
}

// baudDetect lifts the server write deadline (a detection runs up to
// MaxRun) and delegates to the bauddetect handler.
func (s *Service) baudDetect(w http.ResponseWriter, r *http.Request) {
	maxRun := s.d.BaudMaxRun
	if maxRun <= 0 {
		maxRun = 60 * time.Second
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(maxRun + 30*time.Second))
	s.baudMux.ServeHTTP(w, r)
}

// allow runs the authorizer; denials become *contracts.Error.
func (s *Service) allow(p contracts.Principal, action, resource string) error {
	if err := authz.Allow(s.d.Authz, p, action, resource); err != nil {
		var ce *contracts.Error
		if errors.As(err, &ce) {
			return ce
		}
		return contracts.Errf(contracts.ErrForbidden, err.Error())
	}
	return nil
}

// clientKey identifies a REST caller for the one-search-per-client rule:
// the X-CSD-Client-Id header, else the remote host (logsearch's default;
// not the principal's client id, which is random when the header is absent).
func clientKey(r *http.Request) string {
	if id := r.Header.Get(authz.HeaderClientID); id != "" {
		return "id:" + id
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return "addr:" + host
}
