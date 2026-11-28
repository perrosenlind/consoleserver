package logsearch

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Handler serves the search API.
type Handler struct {
	Searcher *Searcher
	// ClientKey identifies the caller for the one-search-per-client rule.
	// nil: X-CSD-Client-Id header, else the remote host.
	ClientKey func(*http.Request) string
	// Authorize, when set, is called before each request (action is
	// "logs.search"); a non-nil error is written as the response.
	Authorize func(r *http.Request, action string) error
}

// NewHandler returns a Handler for s.
func NewHandler(s *Searcher) *Handler { return &Handler{Searcher: s} }

// Register mounts POST /api/v1/search and GET /api/v1/search/presets.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/search", h.search)
	mux.HandleFunc("GET /api/v1/search/presets", h.presets)
}

const maxBody = 64 << 10

func (h *Handler) clientKey(r *http.Request) string {
	if h.ClientKey != nil {
		return h.ClientKey(r)
	}
	if id := r.Header.Get("X-CSD-Client-Id"); id != "" {
		return "id:" + id
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return "addr:" + host
}

func (h *Handler) allow(w http.ResponseWriter, r *http.Request) bool {
	if h.Authorize == nil {
		return true
	}
	if err := h.Authorize(r, "logs.search"); err != nil {
		WriteError(w, err)
		return false
	}
	return true
}

func (h *Handler) search(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	var q Query
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&q); err != nil {
		WriteError(w, contracts.Errf(contracts.ErrInvalid, "invalid JSON body: "+err.Error()))
		return
	}
	res, err := h.Searcher.Run(r.Context(), h.clientKey(r), q)
	if err != nil {
		WriteError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) presets(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": Presets()})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// StatusOf maps a contracts error code to an HTTP status (doc 02 §5).
func StatusOf(code contracts.ErrorCode) int {
	switch code {
	case contracts.ErrNotFound:
		return http.StatusNotFound
	case contracts.ErrInvalid:
		return http.StatusBadRequest
	case contracts.ErrConflict, contracts.ErrLocked, contracts.ErrTXDenied:
		return http.StatusConflict
	case contracts.ErrRiskBlocked, contracts.ErrForbidden:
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

// WriteError writes the {"error": contracts.Error} envelope.
func WriteError(w http.ResponseWriter, err error) {
	var ce *contracts.Error
	if !errors.As(err, &ce) {
		ce = contracts.Errf(contracts.ErrInternal, "internal error")
	}
	writeJSON(w, StatusOf(ce.Code), map[string]any{"error": ce})
}
