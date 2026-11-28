package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"
)

// Listener services (docs/06-rest-api.md §8).
const (
	ServiceWeb = "web" // web UI + /api/v1 + /mcp
	ServiceAPI = "api" // /api/v1 (+ /healthz) only
	ServiceMCP = "mcp" // /mcp (+ /healthz) only
)

// serviceFilter restricts a handler to the paths of one listener service.
// Requests for services not enabled on the listener get 404 (not 403, to
// avoid advertising them).
func serviceFilter(service string, next http.Handler) http.Handler {
	switch service {
	case "", ServiceWeb:
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		ok := p == "/healthz"
		switch service {
		case ServiceAPI:
			ok = ok || strings.HasPrefix(p, "/api/v1/") || p == "/api/v1"
		case ServiceMCP:
			ok = ok || p == "/mcp"
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// bindRetryInterval is the pause between bind attempts.
var bindRetryInterval = 500 * time.Millisecond

// bind listens on addr. IP_FREEBIND is set where supported (Linux) so an
// address that is configured later can be bound now; elsewhere a bind that
// fails with EADDRNOTAVAIL is retried for Config.BindRetry.
func (s *Server) bind(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: freebindControl}
	deadline := time.Now().Add(s.cfg.BindRetry)
	for {
		ln, err := lc.Listen(ctx, "tcp", addr)
		if err == nil {
			return ln, nil
		}
		if s.cfg.BindRetry < 0 || !errors.Is(err, syscall.EADDRNOTAVAIL) || time.Now().After(deadline) {
			return nil, err
		}
		s.log.Warn("listener address not available yet, retrying", "address", addr, "err", err)
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(bindRetryInterval):
		}
	}
}
