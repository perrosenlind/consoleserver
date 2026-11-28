// Package api serves the broker internal API (docs/02-interfaces.md §4):
// JSON control endpoints mirroring contracts.Broker 1:1 plus the binary
// WebSocket session stream (encoding in internal/broker/wire).
package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/coder/websocket"

	"github.com/perrosenlind/consoleserver/internal/broker/wire"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Authorizer authorizes a request (e.g. mTLS peer identity "app"). A non-nil
// error rejects it with 403 (or the error's own code if it is a contracts.Error).
type Authorizer func(*http.Request) error

// BookmarkLister is optionally implemented by the broker (GET bookmarks).
type BookmarkLister interface {
	ListBookmarks(ctx context.Context, sessionID string) ([]contracts.Bookmark, error)
}

// PortStater is optionally implemented by the broker (GET port-state).
type PortStater interface {
	PortState(ctx context.Context, sessionID string) (contracts.SerialSettings, contracts.ModemLines, error)
}

// Options configures a Server.
type Options struct {
	Authorizer   Authorizer    // nil: allow all (tests / loopback dev only)
	TLS          *tls.Config   // used by Serve when its tlsConf argument is nil; nil = plain HTTP (dev)
	Logs         LogSource     // optional: GET /sessions/{id}/log
	Version      string        // reported by /health
	WriteTimeout time.Duration // per stream frame; default 10s
	MaxBody      int64         // JSON body limit; default 1 MiB
	Logger       *slog.Logger
	// Register mounts additional endpoints (policy, approvals, ...).
	Register func(mux *http.ServeMux)
	// Health, when set, produces the /broker/v1/health report.
	Health func(ctx context.Context) contracts.Health
	// ShutdownGrace bounds the graceful HTTP shutdown before remaining
	// connections are closed (default 5s).
	ShutdownGrace time.Duration
}

// Server is the broker HTTP API.
type Server struct {
	b       contracts.Broker
	o       Options
	log     *slog.Logger
	mux     *http.ServeMux
	started time.Time
	base    context.Context // cancelled on shutdown; ends streams
	cancel  context.CancelFunc
}

// New returns a Server for b.
func New(b contracts.Broker, o Options) *Server {
	if o.WriteTimeout <= 0 {
		o.WriteTimeout = 10 * time.Second
	}
	if o.MaxBody <= 0 {
		o.MaxBody = 1 << 20
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{b: b, o: o, log: o.Logger.With("component", "broker.api"), mux: http.NewServeMux(), started: time.Now(), base: ctx, cancel: cancel}
	s.routes()
	if o.Register != nil {
		o.Register(s.mux)
	}
	return s
}

// Handler returns the HTTP handler (with authorization applied).
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.o.Authorizer != nil {
			if err := s.o.Authorizer(r); err != nil {
				ce := AsError(err)
				if ce.Code == contracts.ErrInternal {
					ce = contracts.Errf(contracts.ErrForbidden, err.Error())
				}
				WriteError(w, ce)
				return
			}
		}
		s.mux.ServeHTTP(w, r)
	})
}

// Serve serves on ln (TLS if tlsConf != nil) until ctx is cancelled, then
// shuts down gracefully (streams are closed).
func (s *Server) Serve(ctx context.Context, ln net.Listener, tlsConf *tls.Config) error {
	if tlsConf == nil {
		tlsConf = s.o.TLS
	}
	hs := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, TLSConfig: tlsConf, ErrorLog: slog.NewLogLogger(s.log.Handler(), slog.LevelWarn)}
	errc := make(chan error, 1)
	go func() {
		if tlsConf != nil {
			errc <- hs.ServeTLS(ln, "", "")
		} else {
			errc <- hs.Serve(ln)
		}
	}()
	select {
	case err := <-errc:
		s.cancel()
		return err
	case <-ctx.Done():
	}
	s.cancel()
	grace := s.o.ShutdownGrace
	if grace <= 0 {
		grace = 5 * time.Second
	}
	sctx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	err := hs.Shutdown(sctx)
	if errors.Is(err, context.DeadlineExceeded) {
		// Connections still busy (or mid-handshake) after the grace period:
		// close them. A slow client must not turn a clean stop (SIGTERM)
		// into a failed exit.
		s.log.Warn("graceful HTTP shutdown timed out; closing remaining connections")
		err = hs.Close()
	}
	<-errc
	return err
}

// Close ends all active streams (also done by Serve on shutdown).
func (s *Server) Close() { s.cancel() }

func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /broker/v1/health", s.health)
	m.HandleFunc("GET /broker/v1/sessions", s.listSessions)
	m.HandleFunc("POST /broker/v1/sessions", s.openSession)
	m.HandleFunc("GET /broker/v1/sessions/{id}", s.getSession)
	m.HandleFunc("DELETE /broker/v1/sessions/{id}", s.closeSession)
	m.HandleFunc("POST /broker/v1/sessions/{id}/input", s.input)
	m.HandleFunc("POST /broker/v1/sessions/{id}/resize", s.resize)
	m.HandleFunc("PUT /broker/v1/sessions/{id}/tx-mode", s.txMode)
	m.HandleFunc("POST /broker/v1/sessions/{id}/config-lock", s.lockAcquire)
	m.HandleFunc("PUT /broker/v1/sessions/{id}/config-lock", s.lockHeartbeat)
	m.HandleFunc("DELETE /broker/v1/sessions/{id}/config-lock", s.lockRelease)
	m.HandleFunc("POST /broker/v1/sessions/{id}/config-lock/force-release", s.lockForceRelease)
	m.HandleFunc("POST /broker/v1/sessions/{id}/config-lock/force-takeover", s.lockForceTakeover)
	m.HandleFunc("PUT /broker/v1/sessions/{id}/settings", s.settings)
	m.HandleFunc("PUT /broker/v1/sessions/{id}/lines", s.lines)
	m.HandleFunc("POST /broker/v1/sessions/{id}/break", s.brk)
	m.HandleFunc("PUT /broker/v1/sessions/{id}/logging", s.logging)
	m.HandleFunc("POST /broker/v1/sessions/{id}/bookmarks", s.addBookmark)
	m.HandleFunc("GET /broker/v1/sessions/{id}/bookmarks", s.listBookmarks)
	m.HandleFunc("GET /broker/v1/sessions/{id}/port-state", s.portState)
	m.HandleFunc("GET /broker/v1/sessions/{id}/log", s.exportLog)
	m.HandleFunc("GET /broker/v1/sessions/{id}/stream", s.stream)
}

// decode reads an optional JSON body into v. An empty body is accepted.
func (s *Server) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.o.MaxBody))
	if err != nil {
		WriteError(w, contracts.Errf(contracts.ErrInvalid, "request body: "+err.Error()))
		return false
	}
	if len(data) == 0 {
		return true
	}
	if err := json.Unmarshal(data, v); err != nil {
		WriteError(w, contracts.Errf(contracts.ErrInvalid, "invalid JSON: "+err.Error()))
		return false
	}
	return true
}

func reply(w http.ResponseWriter, status int, v any, err error) {
	if err != nil {
		WriteError(w, err)
		return
	}
	if v == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, status, v)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if s.o.Health != nil {
		h := s.o.Health(r.Context())
		code := http.StatusOK
		if h.Status == "failing" {
			code = http.StatusServiceUnavailable
		}
		writeJSON(w, code, h)
		return
	}
	writeJSON(w, 200, contracts.Health{Component: "broker", Status: "ok", Version: s.o.Version, Uptime: contracts.Duration(time.Since(s.started).Truncate(time.Second))})
}

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) {
	ss, err := s.b.ListSessions(r.Context())
	if ss == nil {
		ss = []contracts.Session{}
	}
	reply(w, 200, contracts.Page[contracts.Session]{Items: ss}, err)
}

func (s *Server) openSession(w http.ResponseWriter, r *http.Request) {
	var req contracts.OpenSessionRequest
	if !s.decode(w, r, &req) {
		return
	}
	sess, err := s.b.OpenSession(r.Context(), req)
	reply(w, 200, sess, err)
}

func (s *Server) getSession(w http.ResponseWriter, r *http.Request) {
	sess, err := s.b.GetSession(r.Context(), r.PathValue("id"))
	reply(w, 200, sess, err)
}

type principalBody struct {
	Principal contracts.Principal `json:"principal"`
	TTL       contracts.Duration  `json:"ttl,omitempty"`
}

func (s *Server) closeSession(w http.ResponseWriter, r *http.Request) {
	var b principalBody
	if !s.decode(w, r, &b) {
		return
	}
	reply(w, 0, nil, s.b.CloseSession(r.Context(), r.PathValue("id"), b.Principal))
}

func (s *Server) input(w http.ResponseWriter, r *http.Request) {
	var req contracts.TXRequest
	if !s.decode(w, r, &req) {
		return
	}
	err := s.b.Send(r.Context(), r.PathValue("id"), req)
	reply(w, 0, nil, err)
}

func (s *Server) resize(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Cols int `json:"cols"`
		Rows int `json:"rows"`
	}
	if !s.decode(w, r, &b) {
		return
	}
	reply(w, 0, nil, s.b.Resize(r.Context(), r.PathValue("id"), b.Cols, b.Rows))
}

func (s *Server) txMode(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Mode      contracts.TXMode    `json:"mode"`
		Owner     string              `json:"owner"`
		Principal contracts.Principal `json:"principal"`
	}
	if !s.decode(w, r, &b) {
		return
	}
	reply(w, 0, nil, s.b.SetTXMode(r.Context(), r.PathValue("id"), b.Mode, b.Owner, b.Principal))
}

func (s *Server) lockAcquire(w http.ResponseWriter, r *http.Request) {
	var b principalBody
	if !s.decode(w, r, &b) {
		return
	}
	le, err := s.b.AcquireConfigLock(r.Context(), r.PathValue("id"), b.Principal, time.Duration(b.TTL))
	reply(w, 200, le, err)
}

func (s *Server) lockHeartbeat(w http.ResponseWriter, r *http.Request) {
	var b principalBody
	if !s.decode(w, r, &b) {
		return
	}
	le, err := s.b.HeartbeatConfigLock(r.Context(), r.PathValue("id"), b.Principal)
	reply(w, 200, le, err)
}

func (s *Server) lockRelease(w http.ResponseWriter, r *http.Request) {
	var b principalBody
	if !s.decode(w, r, &b) {
		return
	}
	reply(w, 0, nil, s.b.ReleaseConfigLock(r.Context(), r.PathValue("id"), b.Principal))
}

func (s *Server) lockForceRelease(w http.ResponseWriter, r *http.Request) {
	var b principalBody
	if !s.decode(w, r, &b) {
		return
	}
	reply(w, 0, nil, s.b.ForceReleaseConfigLock(r.Context(), r.PathValue("id"), b.Principal))
}

func (s *Server) lockForceTakeover(w http.ResponseWriter, r *http.Request) {
	var b principalBody
	if !s.decode(w, r, &b) {
		return
	}
	le, err := s.b.ForceTakeoverConfigLock(r.Context(), r.PathValue("id"), b.Principal, time.Duration(b.TTL))
	reply(w, 200, le, err)
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Settings  contracts.SerialSettings `json:"settings"`
		Principal contracts.Principal      `json:"principal"`
	}
	if !s.decode(w, r, &b) {
		return
	}
	reply(w, 0, nil, s.b.ApplySettings(r.Context(), r.PathValue("id"), b.Settings, b.Principal))
}

func (s *Server) lines(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Lines     contracts.ModemLines `json:"lines"`
		Principal contracts.Principal  `json:"principal"`
	}
	if !s.decode(w, r, &b) {
		return
	}
	reply(w, 0, nil, s.b.SetLines(r.Context(), r.PathValue("id"), b.Lines, b.Principal))
}

func (s *Server) brk(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Duration  contracts.Duration  `json:"duration"`
		Principal contracts.Principal `json:"principal"`
	}
	if !s.decode(w, r, &b) {
		return
	}
	reply(w, 0, nil, s.b.SendBreak(r.Context(), r.PathValue("id"), time.Duration(b.Duration), b.Principal))
}

// loggingModeSetter is implemented by brokers supporting the tri-state
// logging mode (session.Manager).
type loggingModeSetter interface {
	SetLoggingMode(ctx context.Context, id string, mode contracts.LoggingMode, p contracts.Principal) error
}

// logging: PUT /sessions/{id}/logging {"mode":"auto|on|off"} or the legacy
// {"enabled":bool} (true = on, false = off).
func (s *Server) logging(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Enabled   *bool                 `json:"enabled"`
		Mode      contracts.LoggingMode `json:"mode"`
		Principal contracts.Principal   `json:"principal"`
	}
	if !s.decode(w, r, &b) {
		return
	}
	id := r.PathValue("id")
	if b.Mode != "" {
		ms, ok := s.b.(loggingModeSetter)
		if !ok {
			reply(w, 0, nil, contracts.Errf(contracts.ErrInvalid, "logging mode not supported"))
			return
		}
		reply(w, 0, nil, ms.SetLoggingMode(r.Context(), id, b.Mode, b.Principal))
		return
	}
	if b.Enabled == nil {
		reply(w, 0, nil, contracts.Errf(contracts.ErrInvalid, `"mode" (auto|on|off) or "enabled" required`))
		return
	}
	reply(w, 0, nil, s.b.SetLogging(r.Context(), id, *b.Enabled, b.Principal))
}

func (s *Server) addBookmark(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Comment   string              `json:"comment"`
		Principal contracts.Principal `json:"principal"`
	}
	if !s.decode(w, r, &b) {
		return
	}
	bm, err := s.b.AddBookmark(r.Context(), r.PathValue("id"), b.Comment, b.Principal)
	reply(w, http.StatusCreated, bm, err)
}

func (s *Server) listBookmarks(w http.ResponseWriter, r *http.Request) {
	bl, ok := s.b.(BookmarkLister)
	if !ok {
		WriteError(w, contracts.Errf(contracts.ErrNotFound, "bookmark listing not available"))
		return
	}
	bms, err := bl.ListBookmarks(r.Context(), r.PathValue("id"))
	if bms == nil {
		bms = []contracts.Bookmark{}
	}
	reply(w, 200, contracts.Page[contracts.Bookmark]{Items: bms}, err)
}

func (s *Server) portState(w http.ResponseWriter, r *http.Request) {
	ps, ok := s.b.(PortStater)
	if !ok {
		WriteError(w, contracts.Errf(contracts.ErrNotFound, "port state not available"))
		return
	}
	st, l, err := ps.PortState(r.Context(), r.PathValue("id"))
	reply(w, 200, map[string]any{"settings": st, "lines": l}, err)
}

// stream serves the binary WebSocket session stream.
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var from uint64
	if v := q.Get("from_seq"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			WriteError(w, contracts.Errf(contracts.ErrInvalid, "from_seq"))
			return
		}
		from = n
	}
	if v := q.Get("tail"); v == "1" || v == "true" {
		from = contracts.SeqFromTail // replay the retained ring, then live
	}
	p := contracts.Principal{Name: q.Get("principal"), Source: contracts.Source(q.Get("source")), ClientID: q.Get("client_id"), Remote: q.Get("remote")}
	if p.Name == "" {
		p.Name = "anonymous"
	}
	if p.Source == "" {
		p.Source = contracts.SourceREST
	}
	interactive := q.Get("interactive") == "1" || q.Get("interactive") == "true"
	id := r.PathValue("id")

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(s.base, cancel)
	defer stop()

	sub, err := s.b.Attach(ctx, id, p, from, interactive)
	if err != nil {
		WriteError(w, err)
		return
	}
	defer sub.Close()
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// Only the app (mTLS-authenticated) connects; no browser origin applies.
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(1 << 20)

	rejected := make(chan contracts.Frame, 16) // bounded; overflow is dropped
	go func() {
		defer cancel()
		for {
			typ, data, err := c.Read(ctx)
			if err != nil {
				return
			}
			if typ != websocket.MessageBinary || len(data) == 0 {
				continue
			}
			if err := s.b.Send(ctx, id, contracts.TXRequest{Data: data, Principal: p}); err != nil {
				ce := AsError(err)
				f := contracts.Frame{TS: time.Now().UnixNano(), Dir: contracts.DirEvent, Event: &contracts.SessionEvent{
					Type: wire.EvTXRejected, Message: ce.Message, Data: map[string]any{"code": string(ce.Code), "details": ce.Details}}}
				select {
				case rejected <- f:
				default:
				}
			}
		}
	}()

	buf := make([]byte, 0, 4096)
	write := func(f contracts.Frame) bool {
		var err error
		buf, err = wire.AppendFrame(buf[:0], f)
		if err != nil {
			s.log.Warn("encode frame", "err", err)
			return true
		}
		wctx, wcancel := context.WithTimeout(ctx, s.o.WriteTimeout)
		defer wcancel()
		return c.Write(wctx, websocket.MessageBinary, buf) == nil
	}
	for {
		select {
		case f, ok := <-sub.Frames():
			if !ok {
				c.Close(websocket.StatusNormalClosure, "session closed")
				return
			}
			if !write(f) {
				return
			}
		case f := <-rejected:
			if !write(f) {
				return
			}
		case <-ctx.Done():
			if errors.Is(s.base.Err(), context.Canceled) {
				c.Close(websocket.StatusGoingAway, "broker shutting down")
			}
			return
		}
	}
}
