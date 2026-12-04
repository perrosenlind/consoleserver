package auth

import (
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Access is the requirement a route places on the caller (ADR-028 §8).
type Access struct {
	// Public routes need no authentication.
	Public bool
	// Min is the minimum role; "" means any authenticated user (self-service).
	Min contracts.Role
}

var (
	accPublic   = Access{Public: true}
	accSelf     = Access{}
	accViewer   = Access{Min: contracts.RoleViewer}
	accOperator = Access{Min: contracts.RoleOperator}
	accAdmin    = Access{Min: contracts.RoleAdmin}
)

// rule classifies route patterns. methods is "GET" (GET and HEAD), "MUT"
// (POST, PUT, PATCH, DELETE) or a single method; path is a glob over the
// pattern path where "*" matches one segment and a trailing "**" any rest.
type rule struct {
	methods string
	path    string
	acc     Access
}

// policy is the central route-policy table, first match wins. It is
// exhaustive by construction: TestRoutePolicyComplete (internal/app/wiring)
// walks every pattern of the real API mux and fails on any route that no
// rule matches. Unmatched routes require admin (fail closed).
var policy = []rule{
	// ---- public ----
	{"GET", "/healthz", accPublic},
	{"GET", "/api/v1/health", accPublic},
	{"GET", "/api/v1/auth/providers", accPublic},
	{"POST", "/api/v1/auth/login", accPublic},
	{"POST", "/api/v1/auth/login/passkey/begin", accPublic},
	{"POST", "/api/v1/auth/login/passkey/finish", accPublic},
	{"*", "/api/v1/auth/providers/*/begin", accPublic},    // reserved (SAML/OIDC)
	{"*", "/api/v1/auth/providers/*/callback", accPublic}, // reserved (SAML/OIDC)

	// ---- self-service ----
	{"POST", "/api/v1/auth/logout", accSelf},
	{"*", "/api/v1/auth/me", accSelf},
	{"*", "/api/v1/auth/me/**", accSelf},

	// ---- auth administration ----
	{"*", "/api/v1/auth/users", accAdmin},
	{"*", "/api/v1/auth/users/**", accAdmin},
	{"*", "/api/v1/auth/sessions", accAdmin},
	{"*", "/api/v1/auth/settings", accAdmin},

	// ---- sensitive reads ----
	{"GET", "/api/v1/files/content", accOperator},
	{"GET", "/api/v1/files/download", accOperator},
	{"GET", "/api/v1/files/text", accOperator},
	{"GET", "/api/v1/pcap/captures/*/download", accOperator},
	{"GET", "/api/v1/pcap/captures/*/file", accOperator},
	{"GET", "/api/v1/pcap/files/*", accOperator},
	{"GET", "/api/v1/secrets", accAdmin},
	{"GET", "/api/v1/secrets/**", accAdmin},
	{"GET", "/api/v1/diagnostics/**", accAdmin},
	{"GET", "/api/v1/diagnostics-bundles", accAdmin},
	{"GET", "/api/v1/diagnostics-bundles/**", accAdmin},
	{"GET", "/api/v1/backups", accAdmin},
	{"GET", "/api/v1/backups/**", accAdmin},
	{"GET", "/api/v1/backup/**", accAdmin},
	{"GET", "/api/v1/network/wifi/profiles/export", accAdmin}, // carries Wi-Fi credentials

	// ---- everything else readable ----
	{"GET", "/api/v1/sessions/*/stream", accViewer}, // WebSocket; viewers are read-only (internal/app/ws)
	{"GET", "/api/v1/**", accViewer},

	// ---- read-only POSTs (queries, previews, validation) ----
	{"POST", "/api/v1/search", accViewer},
	{"POST", "/api/v1/logs/search", accViewer},
	{"POST", "/api/v1/diff", accViewer},
	{"POST", "/api/v1/autocomplete", accViewer},
	{"POST", "/api/v1/cli/complete", accViewer},
	{"POST", "/api/v1/risk-rules/evaluate", accViewer},
	{"POST", "/api/v1/redaction-rules/test", accViewer},
	{"POST", "/api/v1/configs/preview", accViewer},
	{"POST", "/api/v1/workflows/validate", accViewer},
	{"POST", "/api/v1/workflows/dry-run", accViewer},
	{"POST", "/api/v1/workflows/*/validate", accViewer},
	{"POST", "/api/v1/workflows/*/dry-run", accViewer},
	{"POST", "/api/v1/schedules/preview", accViewer},
	{"POST", "/api/v1/plugins/inspect", accViewer},
	{"POST", "/api/v1/pcap/validate-filter", accViewer},

	// ---- admin mutations ----
	{"MUT", "/api/v1/settings/**", accAdmin},
	{"MUT", "/api/v1/system/**", accAdmin},
	{"MUT", "/api/v1/updates/**", accAdmin},
	{"POST", "/api/v1/network/tools/*", accOperator}, // ping/dns/traceroute/tcp-test: diagnostics, not configuration
	{"MUT", "/api/v1/network/**", accAdmin},
	{"MUT", "/api/v1/services/**", accAdmin},
	{"MUT", "/api/v1/storage/**", accAdmin},
	{"MUT", "/api/v1/backup/**", accAdmin},
	{"MUT", "/api/v1/backups", accAdmin},
	{"MUT", "/api/v1/backups/**", accAdmin},
	{"MUT", "/api/v1/secrets", accAdmin},
	{"MUT", "/api/v1/secrets/**", accAdmin},
	{"MUT", "/api/v1/plugins", accAdmin},
	{"MUT", "/api/v1/plugins/**", accAdmin},
	{"MUT", "/api/v1/transfer/services", accAdmin},
	{"MUT", "/api/v1/transfer/services/**", accAdmin},
	{"MUT", "/api/v1/notifications/**", accAdmin},
	{"MUT", "/api/v1/risk-rules", accAdmin},
	{"MUT", "/api/v1/risk-rules/**", accAdmin},
	{"MUT", "/api/v1/redaction-rules", accAdmin},
	{"MUT", "/api/v1/redaction-rules/**", accAdmin},
	{"MUT", "/api/v1/health/thresholds", accAdmin},
	{"MUT", "/api/v1/inventory/settings", accAdmin},
	{"MUT", "/api/v1/diagnostics/**", accAdmin},
	{"MUT", "/api/v1/diagnostics-bundles", accAdmin},
	{"MUT", "/api/v1/profiles/**", accAdmin},                // SSH/Telnet profiles reference vault secrets
	{"MUT", "/api/v1/adapters/*/serial-over-ip", accAdmin}, // opens a network listener

	// ---- operator mutations ----
	{"MUT", "/api/v1/sessions", accOperator},
	{"MUT", "/api/v1/sessions/**", accOperator},
	{"MUT", "/api/v1/adapters/**", accOperator},
	{"MUT", "/api/v1/devices", accOperator},
	{"MUT", "/api/v1/devices/**", accOperator},
	{"MUT", "/api/v1/groups", accOperator},
	{"MUT", "/api/v1/groups/**", accOperator},
	{"MUT", "/api/v1/macros", accOperator},
	{"MUT", "/api/v1/macros/**", accOperator},
	{"MUT", "/api/v1/macro-runs/**", accOperator},
	{"MUT", "/api/v1/workflows", accOperator},
	{"MUT", "/api/v1/workflows/**", accOperator},
	{"MUT", "/api/v1/runs/**", accOperator},
	{"MUT", "/api/v1/schedules", accOperator},
	{"MUT", "/api/v1/schedules/**", accOperator},
	{"MUT", "/api/v1/scripts", accOperator},
	{"MUT", "/api/v1/scripts/**", accOperator},
	{"MUT", "/api/v1/captures", accOperator},
	{"MUT", "/api/v1/captures/**", accOperator},
	{"MUT", "/api/v1/pcap/**", accOperator},
	{"MUT", "/api/v1/files", accOperator},
	{"MUT", "/api/v1/files/**", accOperator},
	{"MUT", "/api/v1/configs/**", accOperator},
	{"MUT", "/api/v1/transfers", accOperator},
	{"MUT", "/api/v1/transfers/**", accOperator},
	{"MUT", "/api/v1/approvals/**", accOperator},
	{"MUT", "/api/v1/events", accOperator},
	{"MUT", "/api/v1/triggers", accOperator},
	{"MUT", "/api/v1/triggers/**", accOperator},
	{"MUT", "/api/v1/maintenance-windows", accOperator},
	{"MUT", "/api/v1/maintenance-windows/**", accOperator},
	{"MUT", "/api/v1/workspaces/**", accOperator},
}

// Classify returns the access requirement for a route pattern
// ("METHOD /path" as registered on the mux, or a path with an explicit
// method). explicit is false when no rule matched; the result is then
// admin (fail closed).
func Classify(method, pattern string) (acc Access, explicit bool) {
	if m, p, ok := strings.Cut(pattern, " "); ok {
		method, pattern = m, p
	}
	if method == "HEAD" {
		method = "GET"
	}
	for _, r := range policy {
		if methodMatch(r.methods, method) && globMatch(r.path, pattern) {
			return r.acc, true
		}
	}
	return accAdmin, false
}

func methodMatch(rule, m string) bool {
	switch rule {
	case "*":
		return true
	case "MUT":
		return m == "POST" || m == "PUT" || m == "PATCH" || m == "DELETE"
	}
	return rule == m
}

// globMatch matches path segments; "*" matches one segment, a final "**"
// matches one or more remaining segments.
func globMatch(glob, path string) bool {
	g := strings.Split(strings.Trim(glob, "/"), "/")
	p := strings.Split(strings.Trim(path, "/"), "/")
	for i, seg := range g {
		if seg == "**" && i == len(g)-1 {
			return len(p) > i
		}
		if i >= len(p) {
			return false
		}
		if seg != "*" && seg != p[i] {
			return false
		}
	}
	return len(p) == len(g)
}

// restrictedAllowed lists the routes a session restricted by
// must_change_password may use.
func passwordChangeAllowed(method, path string) bool {
	switch {
	case method == "GET" && path == "/api/v1/auth/me",
		method == "POST" && path == "/api/v1/auth/logout",
		method == "POST" && path == "/api/v1/auth/me/password":
		return true
	}
	return false
}

// enrollmentAllowed lists the routes a session flagged
// passkey_enrollment_required may use: /auth/me/** and logout, except
// minting API tokens (which would bypass the enrollment requirement).
func enrollmentAllowed(method, path string) bool {
	if method == "POST" && path == "/api/v1/auth/logout" {
		return true
	}
	if path == "/api/v1/auth/me/tokens" && method != "GET" {
		return false
	}
	return path == "/api/v1/auth/me" || strings.HasPrefix(path, "/api/v1/auth/me/")
}
