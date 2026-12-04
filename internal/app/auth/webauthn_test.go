package auth

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestPasskeyRegistrationAndPasswordlessLogin(t *testing.T) {
	f := newFixture(t)
	f.configurePasskeys()
	ctx := context.Background()
	u := f.user("alice", contracts.RoleOperator)
	k := f.enroll(u)
	if !f.ev.has("auth.passkey_added") {
		t.Fatal("no passkey_added event")
	}
	items, err := f.svc.ListPasskeys(ctx, u.ID)
	if err != nil || len(items) != 1 || items[0].Name != "laptop" || items[0].Transports[0] != "internal" ||
		items[0].AAGUID != "00000000-0000-0000-0000-000000000000" {
		t.Fatalf("%v %+v", err, items)
	}

	cid, opts, err := f.svc.BeginPasskeyLogin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, pk := challengeOf(t, opts)
	if pk["userVerification"] != "required" {
		t.Fatalf("passwordless must require UV: %v", pk)
	}
	res, err := f.svc.FinishPasskeyLogin(ctx, cid, k.assert(t, opts), SessionMeta{Remote: "192.0.2.9"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "ok" || res.User.ID != u.ID || res.Session.AuthMethod != contracts.AuthPasskey || res.Cookie == "" {
		t.Fatalf("%+v", res)
	}
	// replayed ceremony: single use
	if _, err := f.svc.FinishPasskeyLogin(ctx, cid, k.assert(t, opts), SessionMeta{}); !hasCode(err, contracts.ErrInvalid) {
		t.Fatalf("replay: %v", err)
	}
	// the stored counter advanced
	ps, _ := f.svc.Store().ListPasskeys(ctx, u.ID)
	if ps[0].SignCount != 1 || ps[0].LastUsedAt.IsZero() {
		t.Fatalf("%+v", ps[0])
	}
}

func hasCode(err error, code contracts.ErrorCode) bool {
	ce, ok := err.(*contracts.Error)
	return ok && ce.Code == code
}

func TestPasskeyCounterRegression(t *testing.T) {
	f := newFixture(t)
	f.configurePasskeys()
	ctx := context.Background()
	u := f.user("bob", contracts.RoleViewer)
	k := f.enroll(u)
	cid, opts, _ := f.svc.BeginPasskeyLogin(ctx)
	k.count = 10
	if _, err := f.svc.FinishPasskeyLogin(ctx, cid, k.assert(t, opts), SessionMeta{}); err != nil {
		t.Fatal(err)
	}
	// a clone presents an older counter
	k.count = 5
	cid, opts, _ = f.svc.BeginPasskeyLogin(ctx)
	if _, err := f.svc.FinishPasskeyLogin(ctx, cid, k.assert(t, opts), SessionMeta{}); !hasCode(err, contracts.ErrUnauthenticated) {
		t.Fatalf("regression accepted: %v", err)
	}
	if !f.ev.has("auth.passkey_counter_regression") {
		t.Fatal("not audited")
	}
}

func TestPasskeyZeroCountersAllowed(t *testing.T) {
	f := newFixture(t)
	f.configurePasskeys()
	ctx := context.Background()
	u := f.user("zed", contracts.RoleViewer)
	k := f.enroll(u)
	k.fixed = true // authenticators without a counter always send 0
	for range 2 {
		cid, opts, _ := f.svc.BeginPasskeyLogin(ctx)
		if _, err := f.svc.FinishPasskeyLogin(ctx, cid, k.assert(t, opts), SessionMeta{}); err != nil {
			t.Fatalf("zero counters must be accepted: %v", err)
		}
	}
}

func TestPasskeyWrongOriginAndRPID(t *testing.T) {
	f := newFixture(t)
	f.configurePasskeys()
	ctx := context.Background()
	u := f.user("carol", contracts.RoleViewer)
	k := f.enroll(u)

	k.origin = "https://evil.example.net"
	cid, opts, _ := f.svc.BeginPasskeyLogin(ctx)
	if _, err := f.svc.FinishPasskeyLogin(ctx, cid, k.assert(t, opts), SessionMeta{}); !hasCode(err, contracts.ErrUnauthenticated) {
		t.Fatalf("wrong origin: %v", err)
	}
	k.origin, k.rpID = testOrigin, "other.example.com"
	cid, opts, _ = f.svc.BeginPasskeyLogin(ctx)
	if _, err := f.svc.FinishPasskeyLogin(ctx, cid, k.assert(t, opts), SessionMeta{}); !hasCode(err, contracts.ErrUnauthenticated) {
		t.Fatalf("wrong rp id: %v", err)
	}
	// registration with a wrong origin fails too
	k2 := newSoftKey()
	k2.origin = "https://evil.example.net"
	id := &Identity{User: u, Role: u.Role}
	rcid, ropts, _ := f.svc.BeginRegistration(ctx, id, "x")
	if _, err := f.svc.FinishRegistration(ctx, id, rcid, k2.register(t, ropts)); !hasCode(err, contracts.ErrInvalid) {
		t.Fatalf("registration wrong origin: %v", err)
	}
	if !f.ev.has("auth.login_failed") {
		t.Fatal("failures not audited")
	}
}

func TestPasskeyCeremonyExpiryAndPurpose(t *testing.T) {
	f := newFixture(t)
	f.configurePasskeys()
	ctx := context.Background()
	u := f.user("dave", contracts.RoleViewer)
	k := f.enroll(u)
	cid, opts, _ := f.svc.BeginPasskeyLogin(ctx)
	f.clk.add(6 * time.Minute)
	if _, err := f.svc.FinishPasskeyLogin(ctx, cid, k.assert(t, opts), SessionMeta{}); !hasCode(err, contracts.ErrInvalid) {
		t.Fatalf("expired: %v", err)
	}
	// a registration ceremony cannot finish a login
	id := &Identity{User: u, Role: u.Role}
	rcid, _, _ := f.svc.BeginRegistration(ctx, id, "x")
	if _, err := f.svc.FinishPasskeyLogin(ctx, rcid, []byte(`{}`), SessionMeta{}); !hasCode(err, contracts.ErrInvalid) {
		t.Fatalf("purpose: %v", err)
	}
	if _, err := f.svc.FinishPasskeyLogin(ctx, "nope", []byte(`{}`), SessionMeta{}); !hasCode(err, contracts.ErrInvalid) {
		t.Fatal("unknown ceremony")
	}
	// malformed credential
	cid, _, _ = f.svc.BeginPasskeyLogin(ctx)
	if _, err := f.svc.FinishPasskeyLogin(ctx, cid, []byte(`{"id":1}`), SessionMeta{}); !hasCode(err, contracts.ErrInvalid) {
		t.Fatalf("malformed: %v", err)
	}
}

func TestCeremoniesBounded(t *testing.T) {
	c := newCeremonies(3, time.Minute)
	now := time.Now()
	var ids []string
	for range 5 {
		ids = append(ids, c.put(&ceremony{purpose: purposeLogin}, now))
	}
	if c.len() != 3 {
		t.Fatal(c.len())
	}
	if _, err := c.take(ids[0], now, purposeLogin); err == nil {
		t.Fatal("oldest not evicted")
	}
	if _, err := c.take(ids[4], now, purposeLogin); err != nil {
		t.Fatal(err)
	}
	if _, err := c.take(ids[3], now, purposeRegister); err == nil {
		t.Fatal("purpose mismatch accepted")
	}
	if _, err := c.take(ids[3], now, purposeLogin); err == nil {
		t.Fatal("ceremony reusable after failed take")
	}
}

func TestSecondFactorLogin(t *testing.T) {
	f := newFixture(t)
	f.configurePasskeys()
	ctx := context.Background()
	u := f.user("erin", contracts.RoleAdmin)
	k := f.enroll(u)
	if _, err := f.svc.UpdateSettings(ctx, WebAuthnSettings{RPID: testRPID}, Policy{RequirePasskey: "admins"}, false); err != nil {
		t.Fatal(err)
	}
	h := f.handler()
	r := do(h, "POST", "/api/v1/auth/login", map[string]any{"username": "erin", "password": testPW})
	if r.code != 200 || r.body["status"] != "passkey_required" || cookieOf(r) != "" {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	cid := r.body["ceremony_id"].(string)
	opts := r.body["options"]
	_, pk := challengeOf(t, opts)
	if allow, _ := pk["allowCredentials"].([]any); len(allow) != 1 {
		t.Fatalf("allowCredentials %v", pk)
	}
	r = do(h, "POST", "/api/v1/auth/login/passkey/finish", map[string]any{"ceremony_id": cid, "credential": json.RawMessage(k.assert(t, opts))})
	if r.code != 200 || cookieOf(r) == "" {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	user := r.body["user"].(map[string]any)
	if user["auth_method"] != "password+passkey" || user["passkey_count"].(float64) != 1 {
		t.Fatal(user)
	}

	// another user's passkey cannot complete erin's second factor
	v := f.user("frank", contracts.RoleAdmin)
	k2 := f.enroll(v)
	r = do(h, "POST", "/api/v1/auth/login", map[string]any{"username": "erin", "password": testPW})
	cid, opts = r.body["ceremony_id"].(string), r.body["options"]
	r = do(h, "POST", "/api/v1/auth/login/passkey/finish", map[string]any{"ceremony_id": cid, "credential": json.RawMessage(k2.assert(t, opts))})
	if r.code != 401 {
		t.Fatalf("foreign passkey: %d %s", r.code, r.raw)
	}
}

func TestEnrollmentRequired(t *testing.T) {
	f := newFixture(t)
	f.configurePasskeys()
	ctx := context.Background()
	f.user("gina", contracts.RoleOperator)
	if _, err := f.svc.UpdateSettings(ctx, WebAuthnSettings{RPID: testRPID}, Policy{RequirePasskey: "all"}, false); err != nil {
		t.Fatal(err)
	}
	h := f.handler()
	c := login(t, h, "gina", testPW)
	me := do(h, "GET", "/api/v1/auth/me", nil, "Cookie", c)
	if me.body["passkey_enrollment_required"] != true {
		t.Fatal(me.raw)
	}
	if r := do(h, "GET", "/api/v1/devices", nil, "Cookie", c); r.code != 403 || r.detail("reason") != "passkey_enrollment_required" {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	if r := do(h, "POST", "/api/v1/auth/me/tokens", map[string]any{"name": "x"}, "Cookie", c); r.code != 403 {
		t.Fatalf("token minting must be blocked during enrollment: %d", r.code)
	}
	r := do(h, "POST", "/api/v1/auth/me/passkeys/begin", map[string]any{"name": "key"}, "Cookie", c)
	if r.code != 200 {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	k := newSoftKey()
	r = do(h, "POST", "/api/v1/auth/me/passkeys/finish", map[string]any{"ceremony_id": r.body["ceremony_id"],
		"credential": json.RawMessage(k.register(t, r.body["options"]))}, "Cookie", c)
	if r.code != 201 || r.body["name"] != "key" {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	// the current session is released immediately
	if r := do(h, "GET", "/api/v1/devices", nil, "Cookie", c); r.code != 299 {
		t.Fatalf("%d %s", r.code, r.raw)
	}
}

func TestReverifyAndFreshDeletion(t *testing.T) {
	f := newFixture(t)
	f.configurePasskeys()
	u := f.user("hank", contracts.RoleViewer)
	k := f.enroll(u)
	h := f.handler()
	c := login(t, h, "hank", testPW)
	list := do(h, "GET", "/api/v1/auth/me/passkeys", nil, "Cookie", c)
	pid := list.body["items"].([]any)[0].(map[string]any)["id"].(string)
	if r := do(h, "PATCH", "/api/v1/auth/me/passkeys/"+pid, map[string]any{"name": "renamed"}, "Cookie", c); r.code != 200 || r.body["name"] != "renamed" {
		t.Fatal(r.raw)
	}
	f.clk.add(16 * time.Minute)
	if r := do(h, "DELETE", "/api/v1/auth/me/passkeys/"+pid, nil, "Cookie", c); r.code != 403 || r.detail("reason") != "fresh_session_required" {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	// wrong password: 401, session survives
	if r := do(h, "POST", "/api/v1/auth/me/reverify", map[string]any{"password": "wrong password!"}, "Cookie", c); r.code != 401 {
		t.Fatalf("%d", r.code)
	}
	// passkey reverify
	r := do(h, "POST", "/api/v1/auth/me/passkeys/reverify/begin", map[string]any{}, "Cookie", c)
	if r.code != 200 {
		t.Fatal(r.raw)
	}
	r = do(h, "POST", "/api/v1/auth/me/passkeys/reverify/finish", map[string]any{"ceremony_id": r.body["ceremony_id"],
		"credential": json.RawMessage(k.assert(t, r.body["options"]))}, "Cookie", c)
	if r.code != 204 {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	if r := do(h, "DELETE", "/api/v1/auth/me/passkeys/"+pid, nil, "Cookie", c); r.code != 204 {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	if !f.ev.has("auth.passkey_removed") {
		t.Fatal("not audited")
	}
	// password reverify path
	f.clk.add(16 * time.Minute)
	if r := do(h, "POST", "/api/v1/auth/me/reverify", map[string]any{"password": testPW}, "Cookie", c); r.code != 204 {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	// no passkeys left: passkey reverify is a conflict
	if r := do(h, "POST", "/api/v1/auth/me/passkeys/reverify/begin", nil, "Cookie", c); r.code != 409 {
		t.Fatalf("%d", r.code)
	}
}

func TestPasskeysNotConfigured(t *testing.T) {
	f := newFixture(t)
	h := f.handler()
	r := do(h, "GET", "/api/v1/auth/providers", nil)
	pk := r.body["passkeys"].(map[string]any)
	if pk["available"] != false || pk["reason"] != "passkeys_not_configured" {
		t.Fatal(r.raw)
	}
	if r := do(h, "POST", "/api/v1/auth/login/passkey/begin", map[string]any{}); r.code != 409 || r.detail("reason") != "passkeys_not_configured" {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	f.user("ivy", contracts.RoleViewer)
	c := login(t, h, "ivy", testPW)
	if r := do(h, "POST", "/api/v1/auth/me/passkeys/begin", map[string]any{"name": "x"}, "Cookie", c); r.code != 409 {
		t.Fatalf("%d", r.code)
	}
}

func TestSettingsRPIDChange(t *testing.T) {
	f := newFixture(t)
	f.configurePasskeys()
	ctx := context.Background()
	u := f.user("jack", contracts.RoleAdmin)
	f.enroll(u)
	v := f.svc.Settings(ctx)
	if v.WebAuthn.RPID != testRPID || len(v.WebAuthn.Origins) != 2 || v.WebAuthn.Origins[1] != "https://csd.example.com:8443" ||
		v.Session.IdleTimeout != "8h0m0s" || v.Policy.RequirePasskey != "off" {
		t.Fatalf("%+v", v)
	}
	// echoing the derived origins with a new rp id is fine; without confirmation it is refused
	_, err := f.svc.UpdateSettings(ctx, WebAuthnSettings{RPID: "new.example.com", Origins: v.WebAuthn.Origins}, Policy{}, false)
	ce, _ := err.(*contracts.Error)
	if ce == nil || ce.Details["reason"] != "confirm_invalidate_required" || ce.Details["passkey_count"] != 1 {
		t.Fatalf("%v", err)
	}
	if _, err := f.svc.UpdateSettings(ctx, WebAuthnSettings{RPID: "new.example.com", Origins: v.WebAuthn.Origins}, Policy{}, true); err != nil {
		t.Fatal(err)
	}
	if n, _ := f.svc.Store().CountAllPasskeys(ctx); n != 0 {
		t.Fatal("passkeys not removed")
	}
	cases := []struct {
		w WebAuthnSettings
		p Policy
	}{
		{WebAuthnSettings{RPID: "192.0.2.10"}, Policy{}},
		{WebAuthnSettings{RPID: "bad_name.example"}, Policy{}},
		{WebAuthnSettings{RPID: "a.example.com", Origins: []string{"https://evil.example.net"}}, Policy{}},
		{WebAuthnSettings{RPID: "a.example.com", Origins: []string{"http://a.example.com"}}, Policy{}},
		{WebAuthnSettings{RPID: "a.example.com"}, Policy{RequirePasskey: "sometimes"}},
		{WebAuthnSettings{RPID: "a.example.com", RPDisplayName: string(make([]byte, 65))}, Policy{}},
	}
	for i, c := range cases {
		if _, err := f.svc.UpdateSettings(ctx, c.w, c.p, true); !hasCode(err, contracts.ErrInvalid) {
			t.Errorf("case %d: %v", i, err)
		}
	}
	if _, err := f.svc.UpdateSettings(ctx, WebAuthnSettings{RPID: "localhost", Origins: []string{"http://localhost:5173"}}, Policy{RequirePasskey: "all"}, true); err != nil {
		t.Fatal(err)
	}
	if !ValidRPID("csd.local") || ValidRPID("") || ValidRPID("-a.com") || ValidRPID("[::1]") {
		t.Fatal("ValidRPID")
	}
}
