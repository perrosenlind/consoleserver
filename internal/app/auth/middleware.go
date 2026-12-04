package auth

import (
	"context"
	"net/http"
	"regexp"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func principalFrom(ctx context.Context) (contracts.Principal, bool) { return authz.FromContext(ctx) }

type identityKey struct{}

// IdentityFrom returns the authenticated identity attached by the middleware.
func IdentityFrom(ctx context.Context) (*Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(*Identity)
	return id, ok && id != nil
}

// PatternFunc returns the API route pattern serving r ("" = none).
type PatternFunc func(r *http.Request) string

var streamPath = regexp.MustCompile(`^/api/v1/sessions/[^/]+/stream$`)

// route classifies a request by path and the API mux pattern.
func route(r *http.Request, patterns PatternFunc) (pattern string, acc Access, explicit bool) {
	p := r.URL.Path
	method := r.Method
	switch {
	case p == "/mcp":
		return "/mcp", accViewer, true // bearer only; per-method/tool roles in internal/app/mcp
	case p == "/healthz":
		acc, ok := Classify(method, "/healthz")
		return "/healthz", acc, ok
	case strings.HasPrefix(p, "/api/"):
		if (method == http.MethodGet || method == http.MethodHead) && streamPath.MatchString(p) {
			acc, ok := Classify(method, "/api/v1/sessions/{id}/stream")
			return "GET /api/v1/sessions/{id}/stream", acc, ok
		}
		if patterns != nil {
			pattern = patterns(r)
		}
		if pattern == "" {
			return "", accAdmin, false // unknown endpoint: fail closed
		}
		acc, ok := Classify(method, pattern)
		return pattern, acc, ok
	default:
		if method == http.MethodGet || method == http.MethodHead {
			return "", accPublic, true // static web assets (SPA, login page)
		}
		return "", accAdmin, false
	}
}

func writeUnauth(w http.ResponseWriter, r *http.Request, err error) {
	if r.Header.Get("Authorization") != "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="csd"`)
	}
	restx.WriteError(w, err)
}

func forbidden(msg string, details map[string]any) error {
	return &contracts.Error{Code: contracts.ErrForbidden, Message: msg, Details: details}
}

// Middleware authenticates every request and enforces the central route
// policy (ADR-028 §8). Public routes pass with an anonymous principal
// (marked unauthenticated); everything else needs a valid session cookie
// (not on /mcp) or bearer token, else 401. Sessions that must change their
// password or enroll a passkey are restricted to the self-service routes.
func (s *Service) Middleware(patterns PatternFunc) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			base := authz.Resolve(r)
			if s.disabled {
				base.Role = contracts.RoleAdmin
				next.ServeHTTP(w, r.WithContext(authz.WithPrincipal(r.Context(), base)))
				return
			}
			_, acc, _ := route(r, patterns)
			isMCP := r.URL.Path == "/mcp"
			if acc.Public {
				ctx := r.Context()
				// Public API routes still see a valid caller (e.g. the full
				// health report); static assets skip the lookup.
				if strings.HasPrefix(r.URL.Path, "/api/") {
					if id, err := s.AuthenticateRequest(ctx, r, true); err == nil {
						ctx = context.WithValue(authz.WithPrincipal(ctx, id.Principal(base)), identityKey{}, id)
						next.ServeHTTP(w, r.WithContext(ctx))
						return
					}
				}
				ctx = authz.WithUnauthenticated(authz.WithPrincipal(ctx, base))
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			id, err := s.AuthenticateRequest(r.Context(), r, !isMCP)
			if err != nil {
				writeUnauth(w, r, err)
				return
			}
			path := r.URL.Path
			if id.User.MustChangePassword && !passwordChangeAllowed(r.Method, path) {
				restx.WriteError(w, forbidden("you must change your password first", map[string]any{"reason": "password_change_required"}))
				return
			}
			if id.Session != nil && id.Session.EnrollmentRequired && !enrollmentAllowed(r.Method, path) {
				restx.WriteError(w, forbidden("you must register a passkey first", map[string]any{"reason": "passkey_enrollment_required"}))
				return
			}
			if acc.Min != "" && !id.Role.AtLeast(acc.Min) {
				restx.WriteError(w, forbidden("requires role "+string(acc.Min), map[string]any{"required_role": string(acc.Min)}))
				return
			}
			ctx := context.WithValue(authz.WithPrincipal(r.Context(), id.Principal(base)), identityKey{}, id)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
