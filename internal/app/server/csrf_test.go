package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCrossOrigin(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	h := crossOrigin(ok)
	cases := []struct {
		method, path, origin, client string
		want                         int
	}{
		{"GET", "/api/v1/sessions", "", "", 204},
		{"POST", "/api/v1/sessions", "", "", 403},
		{"POST", "/api/v1/sessions", "", "rest", 204},
		{"POST", "/mcp", "", "", 204},
		{"POST", "/mcp", "http://evil.example", "", 403},
		{"GET", "/api/v1/sessions/x/stream", "http://evil.example", "", 403},
		{"POST", "/api/v1/sessions", "http://example.com", "web", 204},
		{"POST", "/api/v1/sessions", "::bad", "web", 403},
		{"DELETE", "/api/v1/sessions/1", "", "", 403},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, c.path, nil)
		r.Host = "example.com"
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if c.client != "" {
			r.Header.Set("X-CSD-Client", c.client)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s %s origin=%q client=%q: %d", c.method, c.path, c.origin, c.client, w.Code)
		}
	}
}
