// Package restx holds the small HTTP helpers shared by the csd-app REST
// feature packages (workflowapi, netapi, riskapi, ...): JSON/error
// envelopes, strict decoding, principal/authz checks and cursor paging.
// It depends only on contracts and api/authz so feature packages need not
// import the api package itself.
package restx

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// DefaultMaxBody bounds JSON request bodies decoded by Decode.
const DefaultMaxBody = 1 << 20

// StatusFor maps an error code to its HTTP status (docs/02-interfaces.md §5).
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
	case contracts.ErrUnauthenticated:
		return http.StatusUnauthorized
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

// AsError converts any error to *contracts.Error. Context errors become
// unavailable; unknown errors become internal with a generic message.
func AsError(err error) *contracts.Error {
	var ce *contracts.Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ce):
		return ce
	case errors.Is(err, context.DeadlineExceeded):
		return contracts.Errf(contracts.ErrUnavailable, "deadline exceeded")
	case errors.Is(err, context.Canceled):
		return contracts.Errf(contracts.ErrUnavailable, "request cancelled")
	default:
		return contracts.Errf(contracts.ErrInternal, "internal error")
	}
}

// WriteJSON writes v as JSON with status and no-store caching.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

// WriteError writes {"error": contracts.Error} with the mapped status.
// Internal errors are logged with their cause, never echoed.
func WriteError(w http.ResponseWriter, err error) {
	ce := AsError(err)
	if ce == nil {
		ce = contracts.Errf(contracts.ErrInternal, "internal error")
	}
	if ce.Code == contracts.ErrInternal {
		slog.Error("internal api error", "err", err)
	}
	WriteJSON(w, StatusFor(ce.Code), map[string]*contracts.Error{"error": ce})
}

// Invalid returns an invalid_argument error.
func Invalid(msg string) *contracts.Error { return contracts.Errf(contracts.ErrInvalid, msg) }

// InvalidField returns an invalid_argument error naming field.
func InvalidField(field, msg string) *contracts.Error {
	return &contracts.Error{Code: contracts.ErrInvalid, Message: field + ": " + msg, Details: map[string]any{"field": field}}
}

// NotFound returns a not_found error for resource id.
func NotFound(resource, id string) *contracts.Error {
	return &contracts.Error{Code: contracts.ErrNotFound, Message: resource + " not found",
		Details: map[string]any{"resource": resource, "id": id}}
}

// Decode strictly decodes one JSON object from r.Body into dst: unknown
// fields and trailing data are rejected, the body is bounded by
// DefaultMaxBody. An empty body is accepted only when optional. On failure
// the error has already been written and false is returned.
func Decode(w http.ResponseWriter, r *http.Request, dst any, optional bool) bool {
	var body io.Reader = http.NoBody
	if r.Body != nil {
		body = io.LimitReader(r.Body, DefaultMaxBody+1)
	}
	b, err := io.ReadAll(body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			WriteJSON(w, http.StatusRequestEntityTooLarge, map[string]*contracts.Error{"error": Invalid("request body too large")})
		} else {
			WriteError(w, Invalid("read body: "+err.Error()))
		}
		return false
	}
	if len(b) > DefaultMaxBody {
		WriteJSON(w, http.StatusRequestEntityTooLarge, map[string]*contracts.Error{"error": Invalid("request body too large")})
		return false
	}
	if len(bytes.TrimSpace(b)) == 0 {
		if optional {
			return true
		}
		WriteError(w, Invalid("request body required"))
		return false
	}
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") && !strings.HasPrefix(ct, "application/merge-patch+json") {
		WriteError(w, Invalid("Content-Type must be application/json"))
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		WriteError(w, Invalid("invalid JSON: "+err.Error()))
		return false
	}
	if dec.More() {
		WriteError(w, Invalid("invalid JSON: trailing data"))
		return false
	}
	return true
}

// Principal returns the request principal (resolved by authz.Middleware).
func Principal(r *http.Request) contracts.Principal { return authz.PrincipalOf(r.Context()) }

// Allow runs the authorization hook for action on resource (ADR-006). On
// denial the error is written and ok is false. A nil Authorizer allows.
func Allow(a authz.Authorizer, w http.ResponseWriter, r *http.Request, action, resource string) (contracts.Principal, bool) {
	p := Principal(r)
	if err := authz.Allow(a, p, action, resource); err != nil {
		var ce *contracts.Error
		if !errors.As(err, &ce) {
			ce = contracts.Errf(contracts.ErrForbidden, err.Error())
		}
		WriteError(w, ce)
		return p, false
	}
	return p, true
}

// PageQuery is a parsed ?limit=&cursor= request.
type PageQuery struct {
	Limit int
	After string // decoded cursor ("" = from start)
}

// Default and maximum page sizes (docs/06-rest-api.md §2.5).
const (
	DefaultPageSize = 100
	MaxPageSize     = 1000
)

// ParsePage parses ?limit= (1..MaxPageSize, default DefaultPageSize) and the
// opaque ?cursor=. On failure the error is written and ok is false.
func ParsePage(w http.ResponseWriter, r *http.Request) (PageQuery, bool) {
	q := PageQuery{Limit: DefaultPageSize}
	if s := r.URL.Query().Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > MaxPageSize {
			WriteError(w, InvalidField("limit", "must be 1.."+strconv.Itoa(MaxPageSize)))
			return q, false
		}
		q.Limit = n
	}
	if c := r.URL.Query().Get("cursor"); c != "" {
		after, err := DecodeCursor(c)
		if err != nil {
			WriteError(w, InvalidField("cursor", "malformed"))
			return q, false
		}
		q.After = after
	}
	return q, true
}

// EncodeCursor makes an opaque cursor from a sort key.
func EncodeCursor(key string) string {
	return base64.RawURLEncoding.EncodeToString([]byte("id:" + key))
}

// DecodeCursor reverses EncodeCursor.
func DecodeCursor(c string) (string, error) {
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil || !strings.HasPrefix(string(b), "id:") {
		return "", errors.New("bad cursor")
	}
	return string(b[3:]), nil
}

// Paginate pages an in-memory slice already sorted by key ascending: it
// returns the items whose key sorts after q.After, at most q.Limit of them,
// and a next cursor when more remain.
func Paginate[T any](items []T, key func(T) string, q PageQuery) contracts.Page[T] {
	out := make([]T, 0, min(len(items), q.Limit))
	more := false
	for _, it := range items {
		if q.After != "" && key(it) <= q.After {
			continue
		}
		if len(out) == q.Limit {
			more = true
			break
		}
		out = append(out, it)
	}
	p := contracts.Page[T]{Items: out}
	if more && len(out) > 0 {
		p.NextCursor = EncodeCursor(key(out[len(out)-1]))
	}
	return p
}

// Routes is something that mounts handlers on a mux (feature packages).
type Routes interface {
	Register(mux *http.ServeMux)
}

// RoutesFunc adapts a function to Routes.
type RoutesFunc func(mux *http.ServeMux)

// Register implements Routes.
func (f RoutesFunc) Register(mux *http.ServeMux) { f(mux) }
