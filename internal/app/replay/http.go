package replay

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Handler serves the replay API.
type Handler struct {
	Store *Store
	// Authorize, when set, is called before each request with an action
	// ("replay.read" or "replay.export") and the session id.
	Authorize func(r *http.Request, action, sessionID string) error
}

// NewHandler returns a Handler for s.
func NewHandler(s *Store) *Handler { return &Handler{Store: s} }

// Register mounts:
//
//	GET /api/v1/replay/{session_id}         asciicast v2 stream
//	GET /api/v1/replay/{session_id}/meta    Metadata
//	GET /api/v1/replay/{session_id}/frames  FramesPage
//	GET /api/v1/replay/{session_id}/export  text|raw|csl|asciicast download
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/replay/{session_id}", h.cast)
	mux.HandleFunc("GET /api/v1/replay/{session_id}/meta", h.meta)
	mux.HandleFunc("GET /api/v1/replay/{session_id}/frames", h.frames)
	mux.HandleFunc("GET /api/v1/replay/{session_id}/export", h.export)
}

func (h *Handler) allow(w http.ResponseWriter, r *http.Request, action string) (string, bool) {
	id := r.PathValue("session_id")
	if h.Authorize != nil {
		if err := h.Authorize(r, action, id); err != nil {
			WriteError(w, err)
			return id, false
		}
	}
	return id, true
}

func (h *Handler) meta(w http.ResponseWriter, r *http.Request) {
	id, ok := h.allow(w, r, "replay.read")
	if !ok {
		return
	}
	md, err := h.Store.Meta(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, md)
}

type queryParser struct {
	q   map[string][]string
	err error
}

func (p *queryParser) get(k string) string {
	if v := p.q[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func (p *queryParser) int64(k string) int64 {
	s := p.get(k)
	if s == "" || p.err != nil {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		p.err = contracts.Errf(contracts.ErrInvalid, k+" must be an integer")
	}
	return v
}

func (p *queryParser) bool(k string) bool {
	s := p.get(k)
	if s == "" || p.err != nil {
		return false
	}
	v, err := strconv.ParseBool(s)
	if err != nil {
		p.err = contracts.Errf(contracts.ErrInvalid, k+" must be a boolean")
	}
	return v
}

func (p *queryParser) time(k string) time.Time {
	s := p.get(k)
	if s == "" || p.err != nil {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		p.err = contracts.Errf(contracts.ErrInvalid, k+" must be RFC3339")
	}
	return t.UTC()
}

func (h *Handler) frames(w http.ResponseWriter, r *http.Request) {
	id, ok := h.allow(w, r, "replay.read")
	if !ok {
		return
	}
	p := &queryParser{q: r.URL.Query()}
	req := FramesRequest{
		FromMS: p.int64("from_ms"), ToMS: p.int64("to_ms"), Cursor: p.get("cursor"),
		MaxBytes: int(p.int64("max_bytes")), IncludeTX: p.bool("tx"), IncludeEvents: p.bool("events"),
	}
	if p.err != nil {
		WriteError(w, p.err)
		return
	}
	page, err := h.Store.Frames(r.Context(), id, req)
	if err != nil {
		WriteError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

// relRange converts from_ms/to_ms offsets to absolute times using the
// recording start (needed by the asciicast stream's ?seek=).
func (h *Handler) relRange(r *http.Request, id string, fromMS, toMS int64, from, to time.Time) (time.Time, time.Time, error) {
	if fromMS == 0 && toMS == 0 {
		return from, to, nil
	}
	md, err := h.Store.Meta(r.Context(), id)
	if err != nil {
		return from, to, err
	}
	if fromMS != 0 {
		from = md.Start.Add(time.Duration(fromMS) * time.Millisecond)
	}
	if toMS != 0 {
		to = md.Start.Add(time.Duration(toMS) * time.Millisecond)
	}
	return from, to, nil
}

func (h *Handler) cast(w http.ResponseWriter, r *http.Request) {
	id, ok := h.allow(w, r, "replay.read")
	if !ok {
		return
	}
	p := &queryParser{q: r.URL.Query()}
	o := AsciicastOptions{From: p.time("from"), To: p.time("to"), IncludeTX: p.bool("tx"), Markers: p.bool("markers"),
		Width: int(p.int64("cols")), Height: int(p.int64("rows"))}
	seek := p.int64("seek")
	if seek == 0 {
		seek = p.int64("from_ms")
	}
	toMS := p.int64("to_ms")
	if p.err != nil {
		WriteError(w, p.err)
		return
	}
	if seek < 0 || toMS < 0 {
		WriteError(w, contracts.Errf(contracts.ErrInvalid, "offsets must not be negative"))
		return
	}
	var err error
	if o.From, o.To, err = h.relRange(r, id, seek, toMS, o.From, o.To); err != nil {
		WriteError(w, err)
		return
	}
	h.stream(w, r, "application/x-asciicast", "", func(out io.Writer) error {
		return h.Store.WriteAsciicast(r.Context(), out, id, o)
	})
}

func (h *Handler) export(w http.ResponseWriter, r *http.Request) {
	id, ok := h.allow(w, r, "replay.export")
	if !ok {
		return
	}
	p := &queryParser{q: r.URL.Query()}
	req := ExportRequest{Format: p.get("format"), From: p.time("from"), To: p.time("to"),
		FromBookmark: p.get("from_bookmark"), ToBookmark: p.get("to_bookmark"),
		IncludeTX: p.bool("tx"), IncludeEvents: p.bool("events"), KeepANSI: p.bool("keep_ansi"),
		Width: int(p.int64("cols")), Height: int(p.int64("rows"))}
	if req.Format == "" {
		req.Format = FormatText
	}
	switch ts := p.get("timestamps"); ts {
	case "", "none":
	case "utc":
		req.Timestamps = true
	case "local":
		req.Timestamps = true
		req.Location = time.Local
	default:
		loc, err := time.LoadLocation(ts)
		if err != nil {
			WriteError(w, contracts.Errf(contracts.ErrInvalid, "timestamps must be utc|local|none or an IANA zone"))
			return
		}
		req.Timestamps, req.Location = true, loc
	}
	if p.err != nil {
		WriteError(w, p.err)
		return
	}
	ctype, ext, ok := ContentType(req.Format)
	if !ok {
		WriteError(w, contracts.Errf(contracts.ErrInvalid, "format must be text|raw|csl|asciicast"))
		return
	}
	h.stream(w, r, ctype, `attachment; filename="session-`+safeName(id)+`.`+ext+`"`, func(out io.Writer) error {
		return h.Store.Export(r.Context(), out, id, req)
	})
}

// deferredWriter delays the response header until the first byte, so an
// error raised before any output becomes a proper JSON error response.
type deferredWriter struct {
	w       http.ResponseWriter
	start   func()
	started bool
}

func (d *deferredWriter) Write(p []byte) (int, error) {
	if !d.started {
		d.started = true
		d.start()
	}
	return d.w.Write(p)
}

func (h *Handler) stream(w http.ResponseWriter, r *http.Request, ctype, disposition string, fn func(io.Writer) error) {
	dw := &deferredWriter{w: w, start: func() {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{}) // long downloads
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if disposition != "" {
			w.Header().Set("Content-Disposition", disposition)
		}
		w.WriteHeader(http.StatusOK)
	}}
	if err := fn(dw); err != nil && !dw.started {
		WriteError(w, err)
		return
	}
	if !dw.started {
		dw.Write(nil) // empty but successful export
	}
}

func safeName(s string) string {
	var b bytes.Buffer
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError writes the {"error": contracts.Error} envelope with the status
// mapped from the code (doc 02 §5).
func WriteError(w http.ResponseWriter, err error) {
	var ce *contracts.Error
	if !errors.As(err, &ce) {
		ce = contracts.Errf(contracts.ErrInternal, "internal error")
	}
	status := http.StatusInternalServerError
	switch ce.Code {
	case contracts.ErrNotFound:
		status = http.StatusNotFound
	case contracts.ErrInvalid:
		status = http.StatusBadRequest
	case contracts.ErrForbidden, contracts.ErrRiskBlocked:
		status = http.StatusForbidden
	case contracts.ErrResourceLimit:
		status = http.StatusTooManyRequests
	case contracts.ErrUnavailable:
		status = http.StatusServiceUnavailable
	case contracts.ErrConflict, contracts.ErrLocked, contracts.ErrTXDenied:
		status = http.StatusConflict
	}
	writeJSON(w, status, map[string]any{"error": ce})
}
