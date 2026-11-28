// Package restutil holds the small JSON/HTTP helpers shared by the event,
// trigger, notify, script and timeline REST handlers. It implements the
// conventions of docs/02-interfaces.md §5 (error envelope, status mapping,
// Principal resolution).
package restutil

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// MaxBodyBytes bounds every JSON request body.
const MaxBodyBytes = 1 << 20

// StatusFor maps an error code to its HTTP status.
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
	default:
		return http.StatusInternalServerError
	}
}

// WriteJSON writes v with the given status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

// WriteError writes the uniform error envelope. Non-contract errors become
// "internal".
func WriteError(w http.ResponseWriter, err error) {
	var ce *contracts.Error
	if !errors.As(err, &ce) {
		ce = contracts.Errf(contracts.ErrInternal, err.Error())
	}
	WriteJSON(w, StatusFor(ce.Code), map[string]any{"error": ce})
}

// DecodeJSON decodes a bounded JSON body into v, rejecting unknown fields.
func DecodeJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, MaxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return contracts.Errf(contracts.ErrInvalid, "invalid JSON body: "+err.Error())
	}
	return nil
}

// PrincipalFrom resolves the v1 anonymous principal (ADR-006).
func PrincipalFrom(r *http.Request) contracts.Principal {
	src := contracts.SourceREST
	if strings.EqualFold(r.Header.Get("X-CSD-Client"), "web") {
		src = contracts.SourceWeb
	}
	return contracts.Principal{
		Name:     "anonymous",
		Source:   src,
		ClientID: r.Header.Get("X-CSD-Client-Id"),
		Remote:   r.RemoteAddr,
	}
}

// QueryTime parses an RFC3339 query parameter; empty yields the zero time.
func QueryTime(r *http.Request, name string) (time.Time, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return time.Time{}, contracts.Errf(contracts.ErrInvalid, name+": expected RFC3339 time")
	}
	return t.UTC(), nil
}

// QueryInt parses an integer query parameter clamped to [1,max]; empty yields def.
func QueryInt(r *http.Request, name string, def, max int) (int, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 0, contracts.Errf(contracts.ErrInvalid, name+": expected positive integer")
	}
	if n > max {
		n = max
	}
	return n, nil
}

// QueryList splits a comma separated, possibly repeated query parameter.
func QueryList(r *http.Request, name string) []string {
	var out []string
	for _, v := range r.URL.Query()[name] {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}
