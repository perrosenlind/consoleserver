package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/backup"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestMiddlewarePublicAndUnauthenticated(t *testing.T) {
	f := newFixture(t)
	h := f.handler()
	for _, c := range []struct{ method, path string }{{"GET", "/healthz"}, {"GET", "/api/v1/health"}, {"GET", "/index.html"},
		{"GET", "/csd-ca.pem"}, {"GET", "/api/v1/auth/providers"}} {
		if r := do(h, c.method, c.path, nil); r.code != 299 && r.code != 200 {
			t.Errorf("%s %s: %d", c.method, c.path, r.code)
		}
	}
	for _, c := range []struct{ method, path string }{{"GET", "/api/v1/devices"}, {"POST", "/mcp"}, {"GET", "/api/v1/sessions/s1/stream"},
		{"GET", "/api/v1/auth/me"}, {"GET", "/api/v1/nope"}} {
		if r := do(h, c.method, c.path, nil); r.code != 401 || r.errCode() != "unauthenticated" {
			t.Errorf("%s %s: %d %s", c.method, c.path, r.code, r.raw)
		}
	}
	if r := do(h, "POST", "/index.html", nil); r.code != 401 {
		t.Fatalf("non-GET static: %d", r.code)
	}
	r := do(h, "GET", "/api/v1/devices", nil, "Authorization", "Bearer nope")
	if r.code != 401 || r.hdr.Get("WWW-Authenticate") != `Bearer realm="csd"` {
		t.Fatal(r.code, r.hdr)
	}
	if r := do(h, "GET", "/api/v1/devices", nil, "Authorization", "Basic eDp5"); r.code != 401 {
		t.Fatal(r.code)
	}
}

func TestMiddlewareRolesAndPrincipal(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	viewer := f.user("viewer1", contracts.RoleViewer)
	f.user("admin1", contracts.RoleAdmin)
	var seen contracts.Principal
	var unauth bool
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/devices", func(w http.ResponseWriter, r *http.Request) {
		seen = authz.PrincipalOf(r.Context())
		w.WriteHeader(299)
	})
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		unauth = authz.IsUnauthenticated(r.Context())
		w.WriteHeader(299)
	})
	mux.HandleFunc("POST /api/v1/devices", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) })
	h := f.svc.Middleware(func(r *http.Request) string { _, p := mux.Handler(r); return p })(mux)

	c := login(t, f.handler(), "viewer1", testPW)
	r := do(h, "GET", "/api/v1/devices", nil, "Cookie", c, "X-CSD-Client", "web", "X-CSD-Client-Id", "cid-1")
	if r.code != 299 || seen.Name != "viewer1" || seen.UserID != viewer.ID || seen.Role != contracts.RoleViewer ||
		seen.Source != contracts.SourceWeb || seen.ClientID != "cid-1" || seen.AuthMethod != contracts.AuthPassword || seen.Provider != "local" {
		t.Fatalf("%d %+v", r.code, seen)
	}
	if r := do(h, "POST", "/api/v1/devices", nil, "Cookie", c); r.code != 403 || r.detail("required_role") != "operator" {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	// health: public, marked unauthenticated without credentials, full with
	do(h, "GET", "/api/v1/health", nil)
	if !unauth {
		t.Fatal("anonymous health not marked")
	}
	do(h, "GET", "/api/v1/health", nil, "Cookie", c)
	if unauth {
		t.Fatal("authenticated health marked")
	}
	// tokens: bearer only on /mcp; cookie ignored there
	tok, _ := f.svc.CreateToken(ctx, &Identity{User: viewer, Role: viewer.Role}, "t", "", 0)
	fh := f.handler()
	if r := do(fh, "POST", "/mcp", nil, "Cookie", c); r.code != 401 {
		t.Fatalf("cookie on /mcp: %d", r.code)
	}
	if r := do(fh, "POST", "/mcp", nil, "Authorization", "Bearer "+tok.Token); r.code != 299 {
		t.Fatalf("bearer on /mcp: %d", r.code)
	}
	// with an Authorization header the cookie is never used
	if r := do(fh, "GET", "/api/v1/devices", nil, "Cookie", c, "Authorization", "Bearer bad"); r.code != 401 {
		t.Fatalf("cookie fallback: %d", r.code)
	}
	r = do(h, "GET", "/api/v1/devices", nil, "Authorization", "Bearer "+tok.Token)
	if r.code != 299 || seen.AuthMethod != contracts.AuthToken || seen.Source != contracts.SourceREST {
		t.Fatalf("%d %+v", r.code, seen)
	}
}

func TestMustChangePasswordGate(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	_, pw, _ := f.svc.CreateUser(ctx, "fresh", "", contracts.RoleOperator, "")
	h := f.handler()
	c := login(t, h, "fresh", pw)
	if r := do(h, "GET", "/api/v1/devices", nil, "Cookie", c); r.code != 403 || r.detail("reason") != "password_change_required" {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	if r := do(h, "GET", "/api/v1/auth/me", nil, "Cookie", c); r.code != 200 || r.body["must_change_password"] != true {
		t.Fatal(r.raw)
	}
	if r := do(h, "GET", "/api/v1/auth/me/tokens", nil, "Cookie", c); r.code != 403 {
		t.Fatal(r.code)
	}
	if r := do(h, "POST", "/api/v1/auth/me/password", map[string]any{"current_password": "nope nope nope", "new_password": "brand new password"}, "Cookie", c); r.code != 401 {
		t.Fatal(r.code)
	}
	if r := do(h, "POST", "/api/v1/auth/me/password", map[string]any{"current_password": pw, "new_password": "brand new password"}, "Cookie", c); r.code != 204 {
		t.Fatal(r.code, r.raw)
	}
	if r := do(h, "GET", "/api/v1/devices", nil, "Cookie", c); r.code != 299 {
		t.Fatalf("gate not lifted for the current session: %d", r.code)
	}
	if r := do(h, "POST", "/api/v1/auth/logout", map[string]any{}, "Cookie", c); r.code != 204 || cookieOf(r) != "" {
		t.Fatal(r.code)
	}
	if r := do(h, "GET", "/api/v1/devices", nil, "Cookie", c); r.code != 401 {
		t.Fatal("session survived logout", r.code)
	}
	if !f.ev.has("auth.logout") || !f.ev.has("auth.login") {
		t.Fatal(f.ev.types())
	}
}

func TestSelfServiceHandlers(t *testing.T) {
	f := newFixture(t)
	f.user("op1", contracts.RoleOperator)
	h := f.handler()
	c := login(t, h, "op1", testPW)
	c2 := login(t, h, "op1", testPW)
	r := do(h, "POST", "/api/v1/auth/me/tokens", map[string]any{"name": "ci", "role": "viewer", "expires_in_days": 30}, "Cookie", c)
	if r.code != 201 || r.body["token"] == nil || r.body["role"] != "viewer" {
		t.Fatal(r.raw)
	}
	tid := r.body["id"].(string)
	if r := do(h, "POST", "/api/v1/auth/me/tokens", map[string]any{"name": "x", "role": "admin"}, "Cookie", c); r.code != 400 {
		t.Fatal(r.code)
	}
	if r := do(h, "GET", "/api/v1/auth/me/tokens", nil, "Cookie", c); len(r.body["items"].([]any)) != 1 {
		t.Fatal(r.raw)
	}
	if r := do(h, "DELETE", "/api/v1/auth/me/tokens/"+tid, nil, "Cookie", c); r.code != 204 {
		t.Fatal(r.code)
	}
	r = do(h, "GET", "/api/v1/auth/me/sessions", nil, "Cookie", c)
	items := r.body["items"].([]any)
	if len(items) != 2 {
		t.Fatal(r.raw)
	}
	var other string
	for _, it := range items {
		m := it.(map[string]any)
		if m["current"] != true {
			other = m["id"].(string)
		}
		if m["remote"] != "192.0.2.50" || m["auth_method"] != "password" {
			t.Fatal(m)
		}
	}
	if r := do(h, "DELETE", "/api/v1/auth/me/sessions/"+other, nil, "Cookie", c); r.code != 204 {
		t.Fatal(r.code)
	}
	if r := do(h, "GET", "/api/v1/auth/me", nil, "Cookie", c2); r.code != 401 {
		t.Fatal("revoked session alive", r.code)
	}
	if r := do(h, "DELETE", "/api/v1/auth/me/sessions/"+other, nil, "Cookie", c); r.code != 404 {
		t.Fatal(r.code)
	}
	if r := do(h, "GET", "/api/v1/auth/me/passkeys", nil, "Cookie", c); r.code != 200 {
		t.Fatal(r.code)
	}
	// strict bodies
	if r := do(h, "POST", "/api/v1/auth/login", `{"username":"op1","password":"x","extra":1}`); r.code != 400 {
		t.Fatal(r.code)
	}
	if r := do(h, "POST", "/api/v1/auth/login/passkey/finish", map[string]any{"ceremony_id": ""}); r.code != 400 {
		t.Fatal(r.code)
	}
	for _, p := range []string{"/api/v1/auth/me/password", "/api/v1/auth/me/reverify", "/api/v1/auth/me/passkeys/begin",
		"/api/v1/auth/me/passkeys/finish", "/api/v1/auth/me/passkeys/reverify/finish", "/api/v1/auth/me/tokens"} {
		if r := do(h, "POST", p, `{"bogus":1}`, "Cookie", c); r.code != 400 {
			t.Errorf("%s: %d", p, r.code)
		}
	}
	if r := do(h, "PATCH", "/api/v1/auth/me/passkeys/x", `{"bogus":1}`, "Cookie", c); r.code != 400 {
		t.Fatal(r.code)
	}
	if r := do(h, "PATCH", "/api/v1/auth/me/passkeys/x", map[string]any{"name": "n"}, "Cookie", c); r.code != 404 {
		t.Fatal(r.code)
	}
	if r := do(h, "DELETE", "/api/v1/auth/me/passkeys/x", nil, "Cookie", c); r.code != 404 {
		t.Fatal(r.code, r.raw)
	}
}

func TestAdminHandlers(t *testing.T) {
	f := newFixture(t)
	f.user("boss", contracts.RoleAdmin)
	f.user("worker", contracts.RoleOperator)
	h := f.handler()
	c := login(t, h, "boss", testPW)
	wc := login(t, h, "worker", testPW)
	if r := do(h, "GET", "/api/v1/auth/users", nil, "Cookie", wc); r.code != 403 || r.detail("required_role") != "admin" {
		t.Fatal(r.code)
	}
	r := do(h, "POST", "/api/v1/auth/users", map[string]any{"username": "Carl", "role": "viewer"}, "Cookie", c)
	if r.code != 201 || r.body["initial_password"] == nil {
		t.Fatal(r.raw)
	}
	user := r.body["user"].(map[string]any)
	id := user["id"].(string)
	if user["username"] != "carl" || user["must_change_password"] != true || user["token_count"].(float64) != 0 {
		t.Fatal(user)
	}
	if r := do(h, "POST", "/api/v1/auth/users", map[string]any{"username": "dana", "role": "viewer", "password": "dana password 1"}, "Cookie", c); r.code != 201 || r.body["initial_password"] != nil {
		t.Fatal(r.raw)
	}
	if r := do(h, "POST", "/api/v1/auth/users", map[string]any{"username": "carl", "role": "viewer"}, "Cookie", c); r.code != 409 {
		t.Fatal(r.code)
	}
	if r := do(h, "GET", "/api/v1/auth/users", nil, "Cookie", c); len(r.body["items"].([]any)) != 4 {
		t.Fatal(r.raw)
	}
	if r := do(h, "GET", "/api/v1/auth/users/"+id, nil, "Cookie", c); r.body["username"] != "carl" {
		t.Fatal(r.raw)
	}
	if r := do(h, "GET", "/api/v1/auth/users/nope", nil, "Cookie", c); r.code != 404 {
		t.Fatal(r.code)
	}
	if r := do(h, "PATCH", "/api/v1/auth/users/"+id, map[string]any{"role": "operator", "display_name": "Carl C", "disabled": true}, "Cookie", c); r.code != 200 ||
		r.body["role"] != "operator" || r.body["disabled"] != true {
		t.Fatal(r.raw)
	}
	if r := do(h, "PATCH", "/api/v1/auth/users/"+id, `{"x":1}`, "Cookie", c); r.code != 400 {
		t.Fatal(r.code)
	}
	r = do(h, "POST", "/api/v1/auth/users/"+id+"/password", map[string]any{}, "Cookie", c)
	if r.code != 200 || r.body["initial_password"] == nil {
		t.Fatal(r.raw)
	}
	if r := do(h, "POST", "/api/v1/auth/users/"+id+"/password", nil, "Cookie", c); r.code != 200 {
		t.Fatal("empty body", r.code)
	}
	if r := do(h, "POST", "/api/v1/auth/users/"+id+"/password", map[string]any{"password": "explicit password 1"}, "Cookie", c); r.code != 200 || r.body["initial_password"] != nil {
		t.Fatal(r.raw)
	}
	if r := do(h, "GET", "/api/v1/auth/users/"+id+"/passkeys", nil, "Cookie", c); r.code != 200 {
		t.Fatal(r.code)
	}
	if r := do(h, "GET", "/api/v1/auth/users/nope/passkeys", nil, "Cookie", c); r.code != 404 {
		t.Fatal(r.code)
	}
	if r := do(h, "DELETE", "/api/v1/auth/users/"+id+"/passkeys/x", nil, "Cookie", c); r.code != 404 {
		t.Fatal(r.code)
	}
	if r := do(h, "DELETE", "/api/v1/auth/users/"+id, nil, "Cookie", c); r.code != 204 {
		t.Fatal(r.code)
	}
	// the last admin cannot demote themself
	boss, _ := f.svc.Store().GetUserByName(context.Background(), "boss")
	if r := do(h, "PATCH", "/api/v1/auth/users/"+boss.ID, map[string]any{"role": "viewer"}, "Cookie", c); r.code != 409 || r.detail("reason") != "last_admin" {
		t.Fatal(r.code, r.raw)
	}
	if r := do(h, "DELETE", "/api/v1/auth/users/"+boss.ID, nil, "Cookie", c); r.code != 409 {
		t.Fatal(r.code)
	}
	// settings
	r = do(h, "GET", "/api/v1/auth/settings", nil, "Cookie", c)
	if r.code != 200 || r.body["session"].(map[string]any)["max_lifetime"] != "168h0m0s" {
		t.Fatal(r.raw)
	}
	r = do(h, "PUT", "/api/v1/auth/settings", map[string]any{"webauthn": map[string]any{"rp_id": "csd.example.com", "rp_display_name": "Lab", "origins": []string{}},
		"policy": map[string]any{"require_passkey": "admins"}, "session": map[string]any{"idle_timeout": "1h"}, "confirm_invalidate": false}, "Cookie", c)
	if r.code != 200 || r.body["webauthn"].(map[string]any)["rp_id"] != "csd.example.com" {
		t.Fatal(r.raw)
	}
	if r := do(h, "PUT", "/api/v1/auth/settings", map[string]any{"webauthn": map[string]any{"rp_id": "192.0.2.1"}}, "Cookie", c); r.code != 400 {
		t.Fatal(r.code)
	}
	if r := do(h, "PUT", "/api/v1/auth/settings", `{"nope":1}`, "Cookie", c); r.code != 400 {
		t.Fatal(r.code)
	}
	if r := do(h, "POST", "/api/v1/auth/users", `{"nope":1}`, "Cookie", c); r.code != 400 {
		t.Fatal(r.code)
	}
	if r := do(h, "POST", "/api/v1/auth/users", map[string]any{"username": "Bad Name", "role": "viewer"}, "Cookie", c); r.code != 400 {
		t.Fatal(r.code)
	}
	if r := do(h, "PATCH", "/api/v1/auth/users/nope", map[string]any{}, "Cookie", c); r.code != 404 {
		t.Fatal(r.code)
	}
	if r := do(h, "DELETE", "/api/v1/auth/users/nope", nil, "Cookie", c); r.code != 404 {
		t.Fatal(r.code)
	}
	if r := do(h, "POST", "/api/v1/auth/users/nope/password", nil, "Cookie", c); r.code != 404 {
		t.Fatal(r.code)
	}
	if !f.ev.has("auth.settings_changed") {
		t.Fatal("settings not audited")
	}
}

func TestDisabledMode(t *testing.T) {
	f := newFixture(t, func(o *Options) { o.Disabled = true })
	h := f.handler()
	if r := do(h, "POST", "/api/v1/devices", nil); r.code != 299 {
		t.Fatal(r.code)
	}
	r := do(h, "GET", "/api/v1/auth/providers", nil)
	if r.body["auth_disabled"] != true {
		t.Fatal(r.raw)
	}
	if r := do(h, "GET", "/api/v1/auth/me", nil); r.code != 200 || r.body["auth_method"] != "disabled" || r.body["role"] != "admin" {
		t.Fatal(r.raw)
	}
	if r := do(h, "GET", "/api/v1/auth/me/tokens", nil); r.code != 409 || r.detail("reason") != "auth_disabled" {
		t.Fatal(r.raw)
	}
	if r := do(h, "POST", "/api/v1/auth/logout", nil); r.code != 204 {
		t.Fatal(r.code)
	}
}

func TestIdentityHandlersRequireIdentity(t *testing.T) {
	f := newFixture(t)
	// call the handlers directly without the middleware: 401
	mux := http.NewServeMux()
	f.svc.Register(mux)
	for _, c := range []struct{ m, p string }{{"GET", "/api/v1/auth/me"}, {"POST", "/api/v1/auth/me/password"}, {"POST", "/api/v1/auth/me/reverify"},
		{"POST", "/api/v1/auth/me/passkeys/reverify/begin"}, {"POST", "/api/v1/auth/me/passkeys/reverify/finish"},
		{"GET", "/api/v1/auth/me/passkeys"}, {"POST", "/api/v1/auth/me/passkeys/begin"}, {"POST", "/api/v1/auth/me/passkeys/finish"},
		{"PATCH", "/api/v1/auth/me/passkeys/x"}, {"DELETE", "/api/v1/auth/me/passkeys/x"}, {"GET", "/api/v1/auth/me/tokens"},
		{"POST", "/api/v1/auth/me/tokens"}, {"DELETE", "/api/v1/auth/me/tokens/x"}, {"GET", "/api/v1/auth/me/sessions"},
		{"DELETE", "/api/v1/auth/me/sessions/x"}} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(c.m, c.p, nil))
		if w.Code != 401 {
			t.Errorf("%s %s: %d", c.m, c.p, w.Code)
		}
	}
}

func TestBackupSection(t *testing.T) {
	src := newFixture(t)
	ctx := context.Background()
	src.configurePasskeys()
	a := src.user("alpha", contracts.RoleAdmin)
	src.enroll(a)
	tok, _ := src.svc.CreateToken(ctx, &Identity{User: a, Role: a.Role}, "t", "", 0)
	if _, err := src.svc.Login(ctx, "", "alpha", testPW, SessionMeta{}); err != nil {
		t.Fatal(err)
	}
	sec := BackupSection{Store: src.svc.Store()}
	data, err := sec.Export(ctx)
	if err != nil || sec.Name() != "users" {
		t.Fatal(err)
	}
	var doc backupDoc
	_ = json.Unmarshal(data, &doc)
	if len(doc.Users) != 1 || len(doc.Passkeys) != 1 || len(doc.Tokens) != 1 || doc.Users[0].PasswordHash == "" {
		t.Fatalf("%s", data)
	}
	if containsSession := json.Valid(data) && len(data) > 0 && string(data) != "" && jsonHas(data, "token_hash"); containsSession {
		t.Fatal("sessions exported")
	}
	if err := sec.Validate(data); err != nil {
		t.Fatal(err)
	}

	// target with its own admin: merge keeps it, replace drops it but keeps an admin
	dst := newFixture(t)
	local := dst.user("local", contracts.RoleAdmin)
	dsec := BackupSection{Store: dst.svc.Store()}
	if err := dsec.Import(ctx, data, backup.ModeMerge); err != nil {
		t.Fatal(err)
	}
	if n, _ := dst.svc.Store().CountEnabledAdmins(ctx); n != 2 {
		t.Fatal(n)
	}
	if _, err := dst.svc.AuthenticateToken(ctx, tok.Token); err != nil {
		t.Fatal("token not restored", err)
	}
	if _, err := dst.svc.Login(ctx, "", "alpha", testPW, SessionMeta{}); err != nil {
		t.Fatal("password hash not restored", err)
	}
	// idempotent re-import
	if err := dsec.Import(ctx, data, backup.ModeMerge); err != nil {
		t.Fatal(err)
	}
	if err := dsec.Import(ctx, data, backup.ModeReplace); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.svc.Store().GetUser(ctx, local.ID); !hasCode(err, contracts.ErrNotFound) {
		t.Fatal("replace kept local user")
	}
	// an archive without users never wipes users
	if err := dsec.Import(ctx, json.RawMessage(`{"users":[],"passkeys":[],"tokens":[]}`), backup.ModeReplace); err != nil {
		t.Fatal(err)
	}
	if n, _ := dst.svc.Store().CountEnabledAdmins(ctx); n != 1 {
		t.Fatal("users wiped", n)
	}
	// a replace that leaves no enabled admin is refused
	viewerOnly := `{"users":[{"id":"01X","username":"v","role":"viewer","provider":"local","external_id":"01X","webauthn_handle":"AAAA"}],"passkeys":[],"tokens":[]}`
	if err := dsec.Import(ctx, json.RawMessage(viewerOnly), backup.ModeReplace); err != ErrLastAdmin {
		t.Fatal(err)
	}
	for _, bad := range []string{`[`, `{"users":[{"id":""}]}`, `{"users":[{"id":"a","username":"BAD NAME"}]}`,
		`{"users":[{"id":"a","username":"a","role":"x"}]}`, `{"users":[{"id":"a","username":"a","role":"viewer"}]}`,
		`{"users":[{"id":"a","username":"a","role":"viewer","webauthn_handle":"AAAA","password_hash":"x"}]}`,
		`{"users":[],"passkeys":[{"id":"p","user_id":"zz"}]}`, `{"users":[],"tokens":[{"id":"BAD","user_id":"zz"}]}`} {
		if sec.Validate(json.RawMessage(bad)) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func jsonHas(b []byte, key string) bool {
	return json.Valid(b) && contains(string(b), `"`+key+`"`)
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
