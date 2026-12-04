package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestUnauthenticatedStatus(t *testing.T) {
	if StatusFor(contracts.ErrUnauthenticated) != 401 {
		t.Fatal(StatusFor(contracts.ErrUnauthenticated))
	}
}

func TestHealthReducedWhenUnauthenticated(t *testing.T) {
	e := newEnv(t)
	r := httptest.NewRequest("GET", "/api/v1/health", nil)
	r = r.WithContext(authz.WithUnauthenticated(authz.WithPrincipal(r.Context(), authz.Resolve(r))))
	w := httptest.NewRecorder()
	e.api.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.String() != `{"status":"ok"}`+"\n" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if full := e.do("GET", "/api/v1/health", nil); full.m["components"] == nil {
		t.Fatalf("authenticated health must be complete: %s", full.raw)
	}
}

func TestPatternAndMux(t *testing.T) {
	e := newEnv(t)
	if e.api.Mux() == nil {
		t.Fatal("mux")
	}
	cases := map[string]string{
		"GET /api/v1/sessions/s1":       "GET /api/v1/sessions/{id}",
		"HEAD /api/v1/devices":          "GET /api/v1/devices",
		"POST /api/v1/sessions":         "POST /api/v1/sessions",
		"GET /api/v1/no/such/thing/yet": "",
	}
	for in, want := range cases {
		m, p, _ := cut(in)
		if got := e.api.Pattern(httptest.NewRequest(m, p, nil)); got != want {
			t.Errorf("%s: %q want %q", in, got, want)
		}
	}
}

func cut(s string) (string, string, bool) {
	for i := range s {
		if s[i] == ' ' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

func TestShellNeedsShellAction(t *testing.T) {
	var actions []string
	e := newEnv(t, func(d *Deps) {
		d.Authz = authz.Func(func(_ contracts.Principal, action, _ string) error {
			actions = append(actions, action)
			if action == "sessions.open_shell" {
				return &contracts.Error{Code: contracts.ErrForbidden, Message: "admin only"}
			}
			return nil
		})
	})
	r := e.do("POST", "/api/v1/sessions", map[string]any{"kind": "shell", "target": "local"})
	if r.status != http.StatusForbidden || len(actions) != 2 || actions[1] != "sessions.open_shell" {
		t.Fatalf("%d %v %s", r.status, actions, r.raw)
	}
	actions = nil
	e.fb.AddSession(contracts.KindSerial, "a1")
	if r := e.do("POST", "/api/v1/sessions", map[string]any{"kind": "serial", "target": "a1"}); len(actions) != 1 {
		t.Fatalf("serial must not check the shell action: %v %d", actions, r.status)
	}
}
