// Package authz resolves the request Principal and hosts the authorization
// hook (ADR-006). Authentication itself lives in internal/app/auth
// (ADR-028), which wraps Resolve with the authenticated user and installs
// its Authorizer; without it every caller is "anonymous" and AllowAll
// permits everything.
package authz

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Header names used by clients.
const (
	HeaderClient   = "X-CSD-Client"    // "web" marks the web UI
	HeaderClientID = "X-CSD-Client-Id" // stable client id (attachment, locks)
)

// MaxClientIDLen bounds client-supplied client ids.
const MaxClientIDLen = 128

type ctxKey struct{}

type unauthKey struct{}

// WithUnauthenticated marks ctx as an unauthenticated request on a public
// route (ADR-028 §8): handlers such as GET /api/v1/health then reveal less.
func WithUnauthenticated(ctx context.Context) context.Context {
	return context.WithValue(ctx, unauthKey{}, true)
}

// IsUnauthenticated reports whether ctx was marked by WithUnauthenticated.
func IsUnauthenticated(ctx context.Context) bool {
	v, _ := ctx.Value(unauthKey{}).(bool)
	return v
}

// WithPrincipal returns ctx carrying p.
func WithPrincipal(ctx context.Context, p contracts.Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

// FromContext returns the principal in ctx and whether one was set.
func FromContext(ctx context.Context) (contracts.Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(contracts.Principal)
	return p, ok
}

// PrincipalOf returns the principal in ctx or an anonymous SYSTEM principal.
func PrincipalOf(ctx context.Context) contracts.Principal {
	if p, ok := FromContext(ctx); ok {
		return p
	}
	return contracts.Principal{Name: "anonymous", Source: contracts.SourceSystem}
}

// NewClientID returns a random client id ("c-" + 16 hex chars).
func NewClientID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "c-" + hex.EncodeToString(b[:])
}

// ValidClientID reports whether a client-supplied id is acceptable:
// 1..MaxClientIDLen chars of [A-Za-z0-9._:-].
func ValidClientID(s string) bool {
	if s == "" || len(s) > MaxClientIDLen {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '_', r == ':', r == '-':
		default:
			return false
		}
	}
	return true
}

// Resolve builds the v1 principal for r: anonymous; source WEB when
// X-CSD-Client is "web", else REST; client id from X-CSD-Client-Id (if
// valid) or freshly generated.
func Resolve(r *http.Request) contracts.Principal {
	src := contracts.SourceREST
	if strings.EqualFold(strings.TrimSpace(r.Header.Get(HeaderClient)), "web") {
		src = contracts.SourceWeb
	}
	id := strings.TrimSpace(r.Header.Get(HeaderClientID))
	if !ValidClientID(id) {
		id = NewClientID()
	}
	return contracts.Principal{Name: "anonymous", Source: src, ClientID: id, Remote: r.RemoteAddr}
}

// Middleware attaches a principal to every request that does not have one.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := FromContext(r.Context()); !ok {
			r = r.WithContext(WithPrincipal(r.Context(), Resolve(r)))
		}
		next.ServeHTTP(w, r)
	})
}

// Authorizer decides whether p may perform action on resource. Returning a
// non-nil error (normally *contracts.Error with ErrForbidden) denies.
type Authorizer interface {
	Allow(p contracts.Principal, action, resource string) error
}

// AllowAll is the v1 authorizer: it permits everything (ADR-006).
type AllowAll struct{}

// Allow implements Authorizer.
func (AllowAll) Allow(contracts.Principal, string, string) error { return nil }

// Func adapts a function to Authorizer.
type Func func(p contracts.Principal, action, resource string) error

// Allow implements Authorizer.
func (f Func) Allow(p contracts.Principal, action, resource string) error {
	return f(p, action, resource)
}

// Allow checks with a; a nil Authorizer means AllowAll.
func Allow(a Authorizer, p contracts.Principal, action, resource string) error {
	if a == nil {
		return nil
	}
	return a.Allow(p, action, resource)
}
