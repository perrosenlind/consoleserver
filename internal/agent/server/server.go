// Package server implements the Host Agent internal API (/agent/v1, see
// internal/contracts/agent.go): JSON control endpoints with the
// {"error": contracts.Error} envelope and the binary WebSocket port stream.
//
// Extensions beyond contracts/agent.go (agent-internal, documented here):
//
//	GET    /agent/v1/health/system                 -> health.Snapshot (CPU, RAM, temp, storage, throttling, net)
//	GET    /agent/v1/serial/ports/{key}            -> PortInfo
//	POST   /agent/v1/pty/{key}/resize   {"cols":N,"rows":N}   (PUT /agent/v1/pty/{key}/size: deprecated alias)
//	DELETE /agent/v1/pty/{key}                     (same as POST serial/ports/{key}/close)
//	POST   /agent/v1/usb/identify returns 202 {"path","duration"}; identify runs in the background.
//
// The stream response carries header X-CSD-Ring-Epoch; if it changes between
// connections the agent restarted and seqs were reset.
package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/coder/websocket"

	"github.com/perrosenlind/consoleserver/internal/agent/events"
	"github.com/perrosenlind/consoleserver/internal/agent/health"
	"github.com/perrosenlind/consoleserver/internal/agent/portmgr"
	"github.com/perrosenlind/consoleserver/internal/agent/ptyhost"
	"github.com/perrosenlind/consoleserver/internal/agent/serialport"
	"github.com/perrosenlind/consoleserver/internal/agent/usb"
	"github.com/perrosenlind/consoleserver/internal/agent/wire"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// USB is the USB service used by the server.
type USB interface {
	Topology() contracts.USBNode
	// CheckIdentify validates that path can be identified.
	CheckIdentify(path string) error
	// Identify blocks while identifying.
	Identify(ctx context.Context, path string, d time.Duration) error
}

// PTY is the local-shell service.
type PTY interface {
	Open(req contracts.PTYOpenRequest) (contracts.PortInfo, error)
	Close(key string) error
}

// Health is the health service.
type Health interface {
	Status() (string, map[string]string)
	Latest() health.Snapshot
}

// Authorizer authorizes a request (e.g. by mTLS peer identity and path).
// A nil Authorizer allows everything (tests/dev only).
type Authorizer func(r *http.Request) error

// Options configures the server. Ports and Events are required.
type Options struct {
	Ports        *portmgr.Manager
	Events       *events.Log
	USB          USB    // optional
	PTY          PTY    // optional
	Health       Health // optional
	TLS          *tls.Config
	Authorizer   Authorizer
	// Middleware, when set, wraps the whole mux (after Authorizer), e.g.
	// pki.Authorize with the agent authorization matrix.
	Middleware func(http.Handler) http.Handler
	// Register, when set, mounts additional endpoints (network services,
	// PKI renewal) on the agent mux before it is served.
	Register func(mux *http.ServeMux)
	Logger       *slog.Logger
	Version      string
	MaxStreams   int           // concurrent port streams (default 32)
	MaxLongPolls int           // concurrent event long-polls (default 16)
	WriteTimeout time.Duration // per WS message (default 10s)
	PingEvery    time.Duration // WS ping interval (default 30s)
	MaxTXMessage int           // WS read limit (default 64 KiB)
}

// Server is the agent HTTP server.
type Server struct {
	o       Options
	log     *slog.Logger
	mux     *http.ServeMux
	streams chan struct{}
	polls   chan struct{}
	start   time.Time
	base    context.Context
	cancel  context.CancelFunc
}

// New returns a Server.
func New(o Options) *Server {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.MaxStreams <= 0 {
		o.MaxStreams = 32
	}
	if o.MaxLongPolls <= 0 {
		o.MaxLongPolls = 16
	}
	if o.WriteTimeout <= 0 {
		o.WriteTimeout = 10 * time.Second
	}
	if o.PingEvery <= 0 {
		o.PingEvery = 30 * time.Second
	}
	if o.MaxTXMessage <= 0 {
		o.MaxTXMessage = 64 << 10
	}
	if o.Version == "" {
		o.Version = "dev"
	}
	base, cancel := context.WithCancel(context.Background())
	s := &Server{o: o, log: o.Logger, mux: http.NewServeMux(),
		streams: make(chan struct{}, o.MaxStreams), polls: make(chan struct{}, o.MaxLongPolls),
		start: time.Now(), base: base, cancel: cancel}
	s.routes()
	if o.Register != nil {
		o.Register(s.mux)
	}
	return s
}

func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /agent/v1/health", s.health)
	m.HandleFunc("GET /agent/v1/health/system", s.healthSystem)
	m.HandleFunc("GET /agent/v1/serial/ports", s.listPorts)
	m.HandleFunc("GET /agent/v1/serial/ports/{key}", s.getPort)
	m.HandleFunc("POST /agent/v1/serial/ports/{key}/open", s.openPort)
	m.HandleFunc("POST /agent/v1/serial/ports/{key}/close", s.closePort)
	m.HandleFunc("PUT /agent/v1/serial/ports/{key}/settings", s.settings)
	m.HandleFunc("PUT /agent/v1/serial/ports/{key}/lines", s.lines)
	m.HandleFunc("POST /agent/v1/serial/ports/{key}/break", s.brk)
	m.HandleFunc("GET /agent/v1/serial/ports/{key}/stream", s.stream)
	m.HandleFunc("GET /agent/v1/usb/topology", s.topology)
	m.HandleFunc("POST /agent/v1/usb/identify", s.identify)
	m.HandleFunc("GET /agent/v1/events", s.events)
	m.HandleFunc("POST /agent/v1/pty", s.ptyOpen)
	m.HandleFunc("POST /agent/v1/pty/{key}/resize", s.ptyResize)
	m.HandleFunc("PUT /agent/v1/pty/{key}/size", s.ptyResize) // deprecated alias of POST resize
	m.HandleFunc("DELETE /agent/v1/pty/{key}", s.closePort)
}

// Handler returns the authorized HTTP handler.
func (s *Server) Handler() http.Handler {
	var inner http.Handler = s.mux
	if s.o.Middleware != nil {
		inner = s.o.Middleware(inner)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.o.Authorizer != nil {
			if err := s.o.Authorizer(r); err != nil {
				s.log.Warn("request denied", "path", r.URL.Path, "remote", r.RemoteAddr, "err", err)
				var ce *contracts.Error
				if !errors.As(err, &ce) {
					ce = contracts.Errf(contracts.ErrForbidden, err.Error())
				}
				writeError(w, ce)
				return
			}
		}
		inner.ServeHTTP(w, r)
	})
}

// Serve serves on ln until ctx is done, then shuts down gracefully (open
// streams are closed). TLS is used when Options.TLS is non-nil.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	hs := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
		BaseContext:       func(net.Listener) context.Context { return s.base },
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	if s.o.TLS != nil {
		hs.TLSConfig = s.o.TLS
		ln = tls.NewListener(ln, s.o.TLS)
	}
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	select {
	case err := <-errc:
		s.cancel()
		return err
	case <-ctx.Done():
	}
	s.cancel() // ends streams and long-polls
	sctx, c := context.WithTimeout(context.Background(), 5*time.Second)
	defer c()
	err := hs.Shutdown(sctx)
	<-errc
	return err
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func statusFor(code contracts.ErrorCode) int {
	switch code {
	case contracts.ErrNotFound:
		return http.StatusNotFound
	case contracts.ErrInvalid:
		return http.StatusBadRequest
	case contracts.ErrConflict, contracts.ErrLocked, contracts.ErrTXDenied:
		return http.StatusConflict
	case contracts.ErrForbidden, contracts.ErrRiskBlocked:
		return http.StatusForbidden
	case contracts.ErrApprovalRequired:
		return http.StatusAccepted
	case contracts.ErrResourceLimit:
		return http.StatusTooManyRequests
	case contracts.ErrUnavailable:
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}

func writeError(w http.ResponseWriter, e *contracts.Error) {
	writeJSON(w, statusFor(e.Code), map[string]any{"error": e})
}

// toError maps package errors to the contract envelope.
func toError(err error) *contracts.Error {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce
	}
	code := contracts.ErrInternal
	switch {
	case errors.Is(err, portmgr.ErrNotFound), errors.Is(err, portmgr.ErrNotOpen), errors.Is(err, ptyhost.ErrNotFound):
		code = contracts.ErrNotFound
	case errors.Is(err, portmgr.ErrInvalid), errors.Is(err, serialport.ErrUnsupported),
		errors.Is(err, ptyhost.ErrInvalid), errors.Is(err, usb.ErrNotAdapter):
		code = contracts.ErrInvalid
	case errors.Is(err, portmgr.ErrNotPresent), errors.Is(err, usb.ErrUnavailable):
		code = contracts.ErrUnavailable
	case errors.Is(err, usb.ErrBusy):
		code = contracts.ErrConflict
	case errors.Is(err, ptyhost.ErrRootRefused), errors.Is(err, ptyhost.ErrUserDenied):
		code = contracts.ErrForbidden
	case errors.Is(err, ptyhost.ErrLimit):
		code = contracts.ErrResourceLimit
	}
	return contracts.Errf(code, err.Error())
}

const maxBody = 64 << 10

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeError(w, contracts.Errf(contracts.ErrInvalid, "invalid JSON body: "+err.Error()))
		return false
	}
	return true
}

// decodeOptional accepts an empty body.
func decodeOptional(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.ContentLength == 0 {
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	err := json.NewDecoder(r.Body).Decode(v)
	if err != nil && !errors.Is(err, io.EOF) {
		writeError(w, contracts.Errf(contracts.ErrInvalid, "invalid JSON body: "+err.Error()))
		return false
	}
	return true
}

func (s *Server) port(w http.ResponseWriter, r *http.Request) (*portmgr.Port, bool) {
	p, err := s.o.Ports.Get(r.PathValue("key"))
	if err != nil {
		writeError(w, toError(err))
		return nil, false
	}
	return p, true
}

// ---- handlers ----

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	h := contracts.Health{Component: "agent", Status: "ok", Version: s.o.Version,
		Uptime: contracts.Duration(time.Since(s.start).Round(time.Second))}
	if s.o.Health != nil {
		h.Status, h.Checks = s.o.Health.Status()
	}
	writeJSON(w, http.StatusOK, h)
}

func (s *Server) healthSystem(w http.ResponseWriter, r *http.Request) {
	if s.o.Health == nil {
		writeError(w, contracts.Errf(contracts.ErrUnavailable, "health collector not configured"))
		return
	}
	writeJSON(w, http.StatusOK, s.o.Health.Latest())
}

func (s *Server) listPorts(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.o.Ports.List())
}

func (s *Server) getPort(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	for _, p := range s.o.Ports.List() {
		if p.Key == key {
			writeJSON(w, http.StatusOK, p)
			return
		}
	}
	writeError(w, contracts.Errf(contracts.ErrNotFound, "no such port: "+key))
}

func (s *Server) openPort(w http.ResponseWriter, r *http.Request) {
	var req contracts.PortOpenRequest
	if !decodeOptional(w, r, &req) {
		return
	}
	pi, err := s.o.Ports.Open(r.PathValue("key"), req)
	if err != nil {
		writeError(w, toError(err))
		return
	}
	writeJSON(w, http.StatusOK, pi)
}

func (s *Server) closePort(w http.ResponseWriter, r *http.Request) {
	if err := s.o.Ports.Close(r.PathValue("key")); err != nil {
		writeError(w, toError(err))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request) {
	var set contracts.SerialSettings
	if !decode(w, r, &set) {
		return
	}
	p, ok := s.port(w, r)
	if !ok {
		return
	}
	if err := p.ApplySettings(set); err != nil {
		writeError(w, toError(err))
		return
	}
	writeJSON(w, http.StatusOK, p.Info())
}

func (s *Server) lines(w http.ResponseWriter, r *http.Request) {
	var l contracts.ModemLines
	if !decode(w, r, &l) {
		return
	}
	p, ok := s.port(w, r)
	if !ok {
		return
	}
	if err := p.SetLines(l.DTR, l.RTS); err != nil {
		writeError(w, toError(err))
		return
	}
	writeJSON(w, http.StatusOK, p.Info())
}

func (s *Server) brk(w http.ResponseWriter, r *http.Request) {
	body := struct {
		Duration contracts.Duration `json:"duration"`
	}{Duration: contracts.Duration(250 * time.Millisecond)}
	if !decodeOptional(w, r, &body) {
		return
	}
	p, ok := s.port(w, r)
	if !ok {
		return
	}
	if err := p.Break(time.Duration(body.Duration)); err != nil {
		writeError(w, toError(err))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) topology(w http.ResponseWriter, r *http.Request) {
	if s.o.USB == nil {
		writeError(w, contracts.Errf(contracts.ErrUnavailable, "usb service not configured"))
		return
	}
	writeJSON(w, http.StatusOK, s.o.USB.Topology())
}

func (s *Server) identify(w http.ResponseWriter, r *http.Request) {
	if s.o.USB == nil {
		writeError(w, contracts.Errf(contracts.ErrUnavailable, "usb service not configured"))
		return
	}
	body := struct {
		Path     string             `json:"path"`
		Duration contracts.Duration `json:"duration"`
	}{Duration: contracts.Duration(10 * time.Second)}
	if !decode(w, r, &body) {
		return
	}
	if body.Path == "" {
		writeError(w, contracts.Errf(contracts.ErrInvalid, "path is required"))
		return
	}
	d := min(time.Duration(body.Duration), usb.MaxIdentify)
	if d <= 0 {
		writeError(w, contracts.Errf(contracts.ErrInvalid, "duration must be positive"))
		return
	}
	if err := s.o.USB.CheckIdentify(body.Path); err != nil {
		writeError(w, toError(err))
		return
	}
	go func() {
		if err := s.o.USB.Identify(s.base, body.Path, d); err != nil && !errors.Is(err, context.Canceled) {
			s.log.Warn("identify failed", "path", body.Path, "err", err)
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"path": body.Path, "duration": contracts.Duration(d)})
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	select {
	case s.polls <- struct{}{}:
		defer func() { <-s.polls }()
	default:
		writeError(w, contracts.Errf(contracts.ErrResourceLimit, "too many concurrent event long-polls"))
		return
	}
	s.o.Events.Handler().ServeHTTP(w, r)
}

func (s *Server) ptyOpen(w http.ResponseWriter, r *http.Request) {
	if s.o.PTY == nil {
		writeError(w, contracts.Errf(contracts.ErrUnavailable, "pty service not configured"))
		return
	}
	var req contracts.PTYOpenRequest
	if !decodeOptional(w, r, &req) {
		return
	}
	pi, err := s.o.PTY.Open(req)
	if err != nil {
		writeError(w, toError(err))
		return
	}
	writeJSON(w, http.StatusOK, pi)
}

func (s *Server) ptyResize(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Cols int `json:"cols"`
		Rows int `json:"rows"`
	}
	if !decode(w, r, &body) {
		return
	}
	p, ok := s.port(w, r)
	if !ok {
		return
	}
	if err := p.Resize(body.Cols, body.Rows); err != nil {
		writeError(w, toError(err))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// stream: GET /agent/v1/serial/ports/{key}/stream?from_seq=N
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	p, ok := s.port(w, r)
	if !ok {
		return
	}
	live := true
	var from uint64
	if v := r.URL.Query().Get("from_seq"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			writeError(w, contracts.Errf(contracts.ErrInvalid, "from_seq must be an unsigned integer"))
			return
		}
		from, live = n, false
	}
	select {
	case s.streams <- struct{}{}:
		defer func() { <-s.streams }()
	default:
		writeError(w, contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("too many concurrent streams (max %d)", s.o.MaxStreams)))
		return
	}
	w.Header().Set("X-CSD-Ring-Epoch", p.Ring().Epoch())
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return // Accept already wrote the HTTP error
	}
	defer c.CloseNow()
	c.SetReadLimit(int64(s.o.MaxTXMessage))

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	sub := p.Ring().Subscribe(from, live)
	defer sub.Close()
	key := p.Key()
	s.log.Info("stream attached", "key", key, "from_seq", from, "live", live, "remote", r.RemoteAddr)

	// Reader: client->server binary messages are TX bytes, applied in arrival order.
	go func() {
		defer cancel()
		for {
			typ, data, err := c.Read(ctx)
			if err != nil {
				return
			}
			if typ != websocket.MessageBinary {
				_ = c.Close(websocket.StatusUnsupportedData, "binary TX only")
				return
			}
			if err := p.Send(ctx, data); err != nil {
				if errors.Is(err, portmgr.ErrInvalid) {
					_ = c.Close(websocket.StatusMessageTooBig, err.Error())
				}
				return
			}
		}
	}()
	// Pinger keeps idle streams alive and detects dead peers.
	go func() {
		t := time.NewTicker(s.o.PingEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pctx, pc := context.WithTimeout(ctx, s.o.WriteTimeout)
				err := c.Ping(pctx)
				pc()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()

	buf := make([]byte, 0, 4096)
	for {
		frames, err := sub.Next(ctx)
		if err != nil {
			if errors.Is(err, portmgr.ErrClosed) {
				_ = c.Close(websocket.StatusNormalClosure, "port closed")
			} else if s.base.Err() != nil {
				_ = c.Close(websocket.StatusGoingAway, "agent shutting down")
			}
			s.log.Info("stream detached", "key", key, "cursor", sub.Cursor(), "lost", sub.Lost())
			return
		}
		for _, f := range frames {
			buf, err = wire.Append(buf[:0], f)
			if err != nil {
				s.log.Error("encode frame", "err", err)
				continue
			}
			wctx, wc := context.WithTimeout(ctx, s.o.WriteTimeout)
			err = c.Write(wctx, websocket.MessageBinary, buf)
			wc()
			if err != nil {
				s.log.Info("stream write failed", "key", key, "err", err)
				return
			}
		}
	}
}
