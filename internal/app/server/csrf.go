package server

import (
	"net/http"
	"net/url"
	"strings"
)

// crossOrigin implements ADR-026 §1 (no-auth web hardening):
//   - a request carrying an Origin that does not match its Host is
//     rejected (403), for every path including WebSocket upgrades and /mcp;
//   - state-changing requests (not GET/HEAD/OPTIONS) under /api/v1/ must
//     carry the non-simple header X-CSD-Client (web|rest|mcp), which forces a
//     CORS preflight that always fails because CORS is never enabled.
//     /mcp is exempt (off-the-shelf MCP clients send no custom headers; the
//     Origin check covers browsers).
func crossOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" && !sameOrigin(o, r.Host) {
			forbid(w, "cross-origin request refused")
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if strings.HasPrefix(r.URL.Path, "/api/v1/") && strings.TrimSpace(r.Header.Get("X-CSD-Client")) == "" {
				forbid(w, "state-changing requests must send the X-CSD-Client header (web, rest or mcp)")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// sameOrigin reports whether the Origin header names the request host.
func sameOrigin(origin, host string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, host)
}

func forbid(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`{"error":{"code":"forbidden","message":"` + msg + `"}}` + "\n"))
}
