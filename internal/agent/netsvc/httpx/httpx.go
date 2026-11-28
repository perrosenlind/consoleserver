// Package httpx holds the small HTTP helpers shared by the netsvc HTTP
// handlers: JSON encoding, the contracts error envelope, request decoding,
// authorization wrapping and bounded NDJSON streaming.
package httpx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// MaxBody is the default request body limit.
const MaxBody = 1 << 20

// Authorizer decides whether the caller of r may perform action (e.g.
// "network.write"). It returns nil to allow, or an error (ideally a
// *contracts.Error with code forbidden) to deny. The host agent server
// supplies the mTLS-identity based implementation (only the "app" identity
// may use network/services/pcap endpoints, see docs/02-interfaces.md §7).
type Authorizer interface {
	Allow(r *http.Request, action string) error
}

// AuthorizerFunc adapts a function to Authorizer.
type AuthorizerFunc func(r *http.Request, action string) error

func (f AuthorizerFunc) Allow(r *http.Request, action string) error { return f(r, action) }

// AllowAll permits every request (tests and in-process use only).
var AllowAll = AuthorizerFunc(func(*http.Request, string) error { return nil })

// Guard wraps h so that az must allow action first.
func Guard(az Authorizer, action string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if az == nil {
			WriteError(w, contracts.Errf(contracts.ErrForbidden, "no authorizer configured"))
			return
		}
		if err := az.Allow(r, action); err != nil {
			var ce *contracts.Error
			if !errors.As(err, &ce) {
				ce = contracts.Errf(contracts.ErrForbidden, err.Error())
			}
			WriteError(w, ce)
			return
		}
		h(w, r)
	}
}

// StatusFor maps an error code to an HTTP status (docs/02-interfaces.md §5).
func StatusFor(code contracts.ErrorCode) int {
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

// AsError converts any error into a *contracts.Error (internal by default;
// context deadline/cancel become unavailable).
func AsError(err error) *contracts.Error {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return contracts.Errf(contracts.ErrUnavailable, err.Error())
	}
	return contracts.Errf(contracts.ErrInternal, err.Error())
}

// WriteJSON writes v with status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError writes the {"error": ...} envelope.
func WriteError(w http.ResponseWriter, err error) {
	ce := AsError(err)
	WriteJSON(w, StatusFor(ce.Code), map[string]any{"error": ce})
}

// Reply writes v (200) or the error envelope.
func Reply(w http.ResponseWriter, v any, err error) {
	if err != nil {
		WriteError(w, err)
		return
	}
	if v == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	WriteJSON(w, http.StatusOK, v)
}

// Decode reads a JSON body (bounded by MaxBody) into v. Unknown fields are
// rejected. An empty body leaves v unchanged.
func Decode(r *http.Request, v any) error {
	if r.Body == nil {
		return nil
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, MaxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return contracts.Errf(contracts.ErrInvalid, "invalid JSON body: "+err.Error())
	}
	return nil
}

// Stream writes newline-delimited JSON objects, flushing after each one.
// It is used by the network tools for streaming output.
type Stream struct {
	w       http.ResponseWriter
	enc     *json.Encoder
	flusher http.Flusher
	started bool
}

// NewStream prepares an NDJSON response (headers are sent on first Send).
func NewStream(w http.ResponseWriter) *Stream {
	f, _ := w.(http.Flusher)
	return &Stream{w: w, enc: json.NewEncoder(w), flusher: f}
}

// Send writes one JSON line.
func (s *Stream) Send(v any) error {
	if !s.started {
		s.w.Header().Set("Content-Type", "application/x-ndjson")
		s.w.WriteHeader(http.StatusOK)
		s.started = true
	}
	if err := s.enc.Encode(v); err != nil {
		return err
	}
	if s.flusher != nil {
		s.flusher.Flush()
	}
	return nil
}

// Fail reports err: as an error envelope if nothing was sent yet, otherwise
// as a final {"error":...} line.
func (s *Stream) Fail(err error) {
	if !s.started {
		WriteError(s.w, err)
		return
	}
	_ = s.Send(map[string]any{"error": AsError(err)})
}

// Started reports whether any line has been sent.
func (s *Stream) Started() bool { return s.started }

// WantsStream reports whether the client asked for NDJSON streaming
// (?stream=1 or Accept: application/x-ndjson).
func WantsStream(r *http.Request) bool {
	if v := r.URL.Query().Get("stream"); v == "1" || v == "true" {
		return true
	}
	return strings.Contains(r.Header.Get("Accept"), "application/x-ndjson")
}
