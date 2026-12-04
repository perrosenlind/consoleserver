package wiring

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/auth"
)

// muxPatterns returns every pattern registered on mux. net/http offers no
// listing API, so this walks the ServeMux routing tree by reflection
// (test-only; the floor assertions below catch a changed internal layout).
func muxPatterns(mux *http.ServeMux) []string {
	out := map[string]bool{}
	var walk func(v reflect.Value, seen map[uintptr]bool)
	walk = func(v reflect.Value, seen map[uintptr]bool) {
		switch v.Kind() {
		case reflect.Pointer:
			if v.IsNil() || seen[v.Pointer()] {
				return
			}
			seen[v.Pointer()] = true
			if e := v.Elem(); e.Kind() == reflect.Struct && e.Type().Name() == "pattern" {
				out[e.FieldByName("str").String()] = true
				return
			}
			walk(v.Elem(), seen)
		case reflect.Struct:
			for i := range v.NumField() {
				walk(v.Field(i), seen)
			}
		case reflect.Map:
			it := v.MapRange()
			for it.Next() {
				walk(it.Value(), seen)
			}
		case reflect.Slice, reflect.Array:
			for i := range v.Len() {
				walk(v.Index(i), seen)
			}
		case reflect.Interface:
			if !v.IsNil() {
				walk(v.Elem(), seen)
			}
		}
	}
	walk(reflect.ValueOf(mux), map[uintptr]bool{})
	ps := make([]string, 0, len(out))
	for p := range out {
		ps = append(ps, p)
	}
	sort.Strings(ps)
	return ps
}

// TestRoutePolicyComplete walks every pattern of the real API mux and
// fails when a route has no explicit entry in the ADR-028 route-policy
// table (internal/app/auth/policy.go). Unclassified routes would silently
// require admin.
func TestRoutePolicyComplete(t *testing.T) {
	a, _, _ := build(t)
	ps := muxPatterns(a.API.Mux())
	if len(ps) < 400 {
		t.Fatalf("found only %d patterns; the ServeMux walker no longer matches net/http internals", len(ps))
	}
	want := map[string]bool{"POST /api/v1/sessions": false, "GET /api/v1/auth/me": false, "PUT /api/v1/auth/settings": false}
	for _, p := range ps {
		if _, ok := want[p]; ok {
			want[p] = true
		}
		if p == "/api/v1/" { // catch-all 404
			continue
		}
		method, path, ok := strings.Cut(p, " ")
		if !ok || !strings.HasPrefix(path, "/api/v1/") {
			t.Errorf("pattern without method or outside /api/v1: %q", p)
			continue
		}
		if _, explicit := auth.Classify(method, path); !explicit {
			t.Errorf("route %q has no entry in the route-policy table (internal/app/auth/policy.go)", p)
		}
	}
	for p, found := range want {
		if !found {
			t.Errorf("expected pattern %q not found", p)
		}
	}
}

// TestAuthEnforcedOnRealHandler checks the wired handler without the test
// credentials: protected routes answer 401, public ones stay public, and
// roles are enforced.
func TestAuthEnforcedOnRealHandler(t *testing.T) {
	a, _, _ := build(t)
	h := rawHandler(a)
	get := func(path string, hdr ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, p := range []string{"/api/v1/workflows", "/api/v1/devices", "/api/v1/auth/me", "/api/v1/sessions/x/stream", "/api/v1/nope"} {
		if w := get(p); w.Code != 401 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if w := get("/api/v1/health"); w.Code != 200 || strings.Contains(w.Body.String(), "components") {
		t.Fatalf("public health: %d %s", w.Code, w.Body)
	}
	if w := get("/api/v1/health", "Authorization", "Bearer "+adminToken(t, a)); !strings.Contains(w.Body.String(), "components") {
		t.Fatalf("authenticated health: %s", w.Body)
	}
	for _, p := range []string{"/healthz", "/api/v1/auth/providers", "/"} {
		if w := get(p); w.Code == 401 {
			t.Errorf("%s must be public", p)
		}
	}
	// a viewer token cannot write or read secrets
	ctx := t.Context()
	u, _, err := a.Services.Auth.CreateUser(ctx, "watcher", "", "viewer", "watcher-password")
	if err != nil {
		t.Fatal(err)
	}
	it, _ := a.Services.Auth.CreateToken(ctx, &auth.Identity{User: u, Role: u.Role}, "v", "", 0)
	if w := get("/api/v1/secrets", "Authorization", "Bearer "+it.Token); w.Code != 403 {
		t.Fatalf("viewer secrets: %d", w.Code)
	}
	if w := get("/api/v1/devices", "Authorization", "Bearer "+it.Token); w.Code != 200 {
		t.Fatalf("viewer devices: %d", w.Code)
	}
	r := httptest.NewRequest("POST", "/api/v1/devices", strings.NewReader(`{"name":"x"}`))
	r.Header.Set("Authorization", "Bearer "+it.Token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("viewer write: %d %s", w.Code, w.Body)
	}
	// bearer requests are exempt from X-CSD-Client, cookie requests are not
	adm := adminToken(t, a)
	r = httptest.NewRequest("POST", "/api/v1/devices", strings.NewReader(`{"name":"bearer-dev"}`))
	r.Header.Set("Authorization", "Bearer "+adm)
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 201 {
		t.Fatalf("bearer without X-CSD-Client: %d %s", w.Code, w.Body)
	}
	res, err := a.Services.Auth.Login(ctx, "", testAdmin, "tester-password-1", auth.SessionMeta{})
	if err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest("POST", "/api/v1/devices", strings.NewReader(`{"name":"cookie-dev"}`))
	r.Header.Set("Cookie", auth.CookieName+"="+res.Cookie)
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "X-CSD-Client") {
		t.Fatalf("cookie without X-CSD-Client: %d %s", w.Code, w.Body)
	}
	r = httptest.NewRequest("POST", "/api/v1/devices", strings.NewReader(`{"name":"cookie-dev"}`))
	r.Header.Set("Cookie", auth.CookieName+"="+res.Cookie)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSD-Client", "web")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 201 {
		t.Fatalf("cookie with X-CSD-Client: %d %s", w.Code, w.Body)
	}
}
