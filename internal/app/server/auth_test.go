package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCrossOriginBearerExemption(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	h := crossOrigin(ok)
	cases := []struct {
		auth, cookie string
		want         int
	}{
		{"Bearer csd_x_y", "", 204},
		{"bearer csd_x_y", "", 204},
		{"Bearer ", "", 403},
		{"Basic abc", "", 403},
		{"", "csd_session=abc", 403},
	}
	for _, c := range cases {
		r := httptest.NewRequest("POST", "/api/v1/devices", nil)
		if c.auth != "" {
			r.Header.Set("Authorization", c.auth)
		}
		if c.cookie != "" {
			r.Header.Set("Cookie", c.cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%q %q: %d", c.auth, c.cookie, w.Code)
		}
	}
	// a cross-site Origin is refused even with a bearer token
	r := httptest.NewRequest("POST", "/api/v1/devices", nil)
	r.Host = "example.com"
	r.Header.Set("Origin", "https://evil.example")
	r.Header.Set("Authorization", "Bearer x")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}

func TestNewHandlerAuthHook(t *testing.T) {
	called := false
	authMW := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			if r.URL.Path == "/api/v1/x" {
				w.WriteHeader(401)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	h := NewHandler(Handlers{API: api, Auth: authMW}, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/x", nil))
	if !called || w.Code != 401 {
		t.Fatal(called, w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
}
