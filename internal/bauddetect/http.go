package bauddetect

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Accepter persists accepted settings (e.g. on the adapter record, §7
// "allow accepting and storing the result").
type Accepter interface {
	Accept(ctx context.Context, target string, s contracts.SerialSettings, p contracts.Principal) error
}

// Request is the POST body.
type Request struct {
	Candidates []int              `json:"candidates,omitempty"` // default DefaultRates
	Dwell      contracts.Duration `json:"dwell,omitempty"`      // passive listen per rate (default 1.5s)
	AllowProbe bool               `json:"allow_probe,omitempty"`
	Accept     bool               `json:"accept,omitempty"` // keep and store the recommended setting
	Threshold  float64            `json:"threshold,omitempty"`
	Margin     float64            `json:"margin,omitempty"`
}

// Response is the POST result.
type Response struct {
	Result
	Accepted    bool   `json:"accepted"`
	AcceptError string `json:"accept_error,omitempty"`
}

// Handler serves baud detection over HTTP.
type Handler struct {
	Opener   Opener
	Accepter Accepter // optional; without it accept leaves the port set but does not persist
	// Principal resolves the caller (default: anonymous REST/WEB principal
	// with X-CSD-Client-Id as client id).
	Principal func(*http.Request) contracts.Principal
	// Authorize, when set, is called with action "serial.baud_detect".
	Authorize func(r *http.Request, action, target string) error
	// MaxRun bounds the worst-case duration of one request (default 60s).
	MaxRun time.Duration
	// MaxConcurrent bounds detections running at once (default 2).
	MaxConcurrent int

	mu     sync.Mutex
	active map[string]struct{}
}

// NewHandler returns a Handler using o.
func NewHandler(o Opener) *Handler { return &Handler{Opener: o} }

// Register mounts POST /api/v1/adapters/{id}/baud-detect (doc 06 §5.2).
func (h *Handler) Register(mux *http.ServeMux) {
	h.RegisterAt(mux, "POST /api/v1/adapters/{id}/baud-detect")
}

// RegisterAt mounts the handler on a custom pattern with an {id} wildcard
// (e.g. "POST /broker/v1/sessions/{id}/baud-detect").
func (h *Handler) RegisterAt(mux *http.ServeMux, pattern string) {
	mux.HandleFunc(pattern, h.serve)
}

func (h *Handler) principal(r *http.Request) contracts.Principal {
	if h.Principal != nil {
		return h.Principal(r)
	}
	src := contracts.SourceREST
	if r.Header.Get("X-CSD-Client") == "web" {
		src = contracts.SourceWeb
	}
	return contracts.Principal{Name: "anonymous", Source: src, ClientID: r.Header.Get("X-CSD-Client-Id"), Remote: r.RemoteAddr}
}

func (h *Handler) acquire(target string) (func(), error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.active == nil {
		h.active = map[string]struct{}{}
	}
	max := h.MaxConcurrent
	if max <= 0 {
		max = 2
	}
	if _, busy := h.active[target]; busy {
		return nil, contracts.Errf(contracts.ErrConflict, "baud detection already running for this target")
	}
	if len(h.active) >= max {
		return nil, contracts.Errf(contracts.ErrResourceLimit, "too many baud detections running")
	}
	h.active[target] = struct{}{}
	return func() {
		h.mu.Lock()
		delete(h.active, target)
		h.mu.Unlock()
	}, nil
}

func (h *Handler) serve(w http.ResponseWriter, r *http.Request) {
	target := r.PathValue("id")
	if h.Authorize != nil {
		if err := h.Authorize(r, "serial.baud_detect", target); err != nil {
			writeError(w, err)
			return
		}
	}
	var req Request
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, contracts.Errf(contracts.ErrInvalid, "invalid JSON body: "+err.Error()))
		return
	}
	o := Options{Rates: req.Candidates, Listen: time.Duration(req.Dwell), AllowProbe: req.AllowProbe,
		Threshold: req.Threshold, Margin: req.Margin, ApplyRecommended: req.Accept}
	if _, err := o.withDefaults(); err != nil {
		writeError(w, err)
		return
	}
	maxRun := h.MaxRun
	if maxRun <= 0 {
		maxRun = 60 * time.Second
	}
	if o.MaxDuration() > maxRun {
		writeError(w, contracts.Errf(contracts.ErrInvalid, "candidates × dwell exceeds the maximum run time"))
		return
	}
	done, err := h.acquire(target)
	if err != nil {
		writeError(w, err)
		return
	}
	defer done()
	p := h.principal(r)
	port, original, release, err := h.Opener.Open(r.Context(), target, p)
	if err != nil {
		writeError(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), maxRun+restoreTimeout)
	res, err := Detect(ctx, port, original, o)
	cancel()
	release()
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		writeError(w, err)
		return
	}
	out := Response{Result: res}
	if req.Accept && res.Applied && h.Accepter != nil {
		if aerr := h.Accepter.Accept(context.WithoutCancel(r.Context()), target, *res.Recommended, p); aerr != nil {
			out.AcceptError = aerr.Error()
		} else {
			out.Accepted = true
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, err error) {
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
	case contracts.ErrConflict, contracts.ErrLocked, contracts.ErrTXDenied:
		status = http.StatusConflict
	case contracts.ErrForbidden, contracts.ErrRiskBlocked:
		status = http.StatusForbidden
	case contracts.ErrResourceLimit:
		status = http.StatusTooManyRequests
	case contracts.ErrUnavailable:
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, map[string]any{"error": ce})
}
