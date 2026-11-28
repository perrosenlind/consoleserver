package diff

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Source reads text files by sandbox-relative path (implemented by the file
// manager). Errors should be *contracts.Error; fs.ErrNotExist maps to not_found.
type Source interface {
	ReadText(ctx context.Context, path string) (string, error)
}

// Handler serves POST /api/v1/diff.
type Handler struct {
	Source Source       // nil: only inline text sides are accepted
	Limits Options      // MaxBytes/MaxLines/MaxCost; zero = defaults
	Log    *slog.Logger // nil: slog.Default()
}

// NewHandler returns a Handler reading files from src.
func NewHandler(src Source) *Handler { return &Handler{Source: src} }

// Register mounts the diff endpoint on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/diff", h.serveDiff)
}

// Side is one input of a diff request: exactly one of Path or Text.
type Side struct {
	Path  string  `json:"path,omitempty"`
	Text  *string `json:"text,omitempty"`
	Label string  `json:"label,omitempty"`
}

// Request is the POST /api/v1/diff body.
type Request struct {
	Left             Side     `json:"left"`
	Right            Side     `json:"right"`
	IgnoreWhitespace bool     `json:"ignore_whitespace,omitempty"`
	IgnoreComments   bool     `json:"ignore_comments,omitempty"`
	Vendor           string   `json:"vendor,omitempty"`
	CommentPatterns  []string `json:"comment_patterns,omitempty"`
	Context          *int     `json:"context,omitempty"` // unified; default 3
	Format           string   `json:"format,omitempty"`  // side_by_side (default) | unified
}

const (
	FormatSideBySide = "side_by_side"
	FormatUnified    = "unified"
)

func (h *Handler) logger() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

func (h *Handler) serveDiff(w http.ResponseWriter, r *http.Request) {
	lim := h.Limits.withDefaults()
	// Two sides (JSON-escaped text may grow up to 6x for control chars; allow 2x
	// typical overhead) plus slack for the rest of the request.
	r.Body = http.MaxBytesReader(w, r.Body, int64(lim.MaxBytes)*4+64<<10)
	var req Request
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, h.logger(), contracts.Errf(contracts.ErrResourceLimit, "request body too large"))
			return
		}
		writeError(w, h.logger(), contracts.Errf(contracts.ErrInvalid, "invalid JSON body: "+err.Error()))
		return
	}
	format := req.Format
	if format == "" {
		format = FormatSideBySide
	}
	if format != FormatSideBySide && format != FormatUnified {
		writeError(w, h.logger(), contracts.Errf(contracts.ErrInvalid, "format must be side_by_side or unified"))
		return
	}
	left, ll, err := h.resolve(r.Context(), req.Left, "left")
	if err != nil {
		writeError(w, h.logger(), err)
		return
	}
	right, rl, err := h.resolve(r.Context(), req.Right, "right")
	if err != nil {
		writeError(w, h.logger(), err)
		return
	}
	opt := Options{
		IgnoreWhitespace: req.IgnoreWhitespace,
		IgnoreComments:   req.IgnoreComments,
		Vendor:           req.Vendor,
		CommentPatterns:  req.CommentPatterns,
		Context:          DefaultContext,
		LeftLabel:        ll,
		RightLabel:       rl,
		MaxBytes:         lim.MaxBytes,
		MaxLines:         lim.MaxLines,
		MaxCost:          lim.MaxCost,
	}
	if req.Context != nil {
		opt.Context = *req.Context
	}

	if format == FormatUnified {
		res, err := Unified(left, right, opt)
		if err != nil {
			writeError(w, h.logger(), err)
			return
		}
		if acceptsTextPlain(r) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(res.Text))
			return
		}
		writeJSON(w, http.StatusOK, res)
		return
	}
	res, err := Compare(left, right, opt)
	if err != nil {
		writeError(w, h.logger(), err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func acceptsTextPlain(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept"), ",") {
		mt, _, _ := strings.Cut(strings.TrimSpace(part), ";")
		if strings.EqualFold(strings.TrimSpace(mt), "text/plain") {
			return true
		}
	}
	return false
}

// resolve returns the text and display label of a side.
func (h *Handler) resolve(ctx context.Context, s Side, name string) (string, string, error) {
	switch {
	case s.Path != "" && s.Text != nil:
		return "", "", contracts.Errf(contracts.ErrInvalid, name+": set exactly one of path or text")
	case s.Text != nil:
		label := s.Label
		if label == "" {
			label = name
		}
		return *s.Text, label, nil
	case s.Path != "":
		if h.Source == nil {
			return "", "", contracts.Errf(contracts.ErrUnavailable, "file source not configured")
		}
		txt, err := h.Source.ReadText(ctx, s.Path)
		if err != nil {
			var ce *contracts.Error
			switch {
			case errors.As(err, &ce):
				return "", "", ce
			case errors.Is(err, fs.ErrNotExist):
				return "", "", &contracts.Error{Code: contracts.ErrNotFound, Message: name + ": file not found",
					Details: map[string]any{"path": s.Path}}
			default:
				return "", "", err
			}
		}
		label := s.Label
		if label == "" {
			label = s.Path
		}
		return txt, label, nil
	default:
		return "", "", contracts.Errf(contracts.ErrInvalid, name+": path or text required")
	}
}

func httpStatus(code contracts.ErrorCode) int {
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
	default:
		return http.StatusInternalServerError
	}
}

func writeError(w http.ResponseWriter, log *slog.Logger, err error) {
	var ce *contracts.Error
	if !errors.As(err, &ce) {
		log.Error("diff request failed", "err", err)
		ce = contracts.Errf(contracts.ErrInternal, "internal error")
	}
	writeJSON(w, httpStatus(ce.Code), map[string]any{"error": ce})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
