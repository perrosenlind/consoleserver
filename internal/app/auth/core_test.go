package auth

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestHasherRoundTripAndRehash(t *testing.T) {
	ctx := context.Background()
	h := NewHasher(cheap, 1, 50*time.Millisecond)
	phc, err := h.Hash(ctx, "secret password")
	if err != nil || !strings.HasPrefix(phc, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Fatal(phc, err)
	}
	if ok, re, err := h.Verify(ctx, phc, "secret password"); !ok || re || err != nil {
		t.Fatal(ok, re, err)
	}
	if ok, _, _ := h.Verify(ctx, phc, "wrong"); ok {
		t.Fatal("wrong password accepted")
	}
	h2 := NewHasher(Argon2Params{Memory: 128, Time: 1, Threads: 1, KeyLen: 32, SaltLen: 16}, 0, 0)
	if ok, re, _ := h2.Verify(ctx, phc, "secret password"); !ok || !re {
		t.Fatal("stored params must be honored and flagged for rehash")
	}
	for _, bad := range []string{"", "$argon2i$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA", "$argon2id$v=1$m=64,t=1,p=1$x$y",
		"$argon2id$v=19$m=x$a$b", "$argon2id$v=19$m=999999999,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=64,t=1,p=1$!!$aGFzaGhhc2hoYXNoaGFzaA", "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$!!"} {
		if ok, _, err := h.Verify(ctx, bad, "x"); ok || err != nil {
			t.Errorf("%q: %v %v", bad, ok, err)
		}
	}
	if NewHasher(Argon2Params{}, 0, 0).Params != DefaultArgon2 {
		t.Fatal("defaults")
	}
}

func TestHasherConcurrencyBound(t *testing.T) {
	h := NewHasher(cheap, 1, 20*time.Millisecond)
	h.sem <- struct{}{} // occupy the only slot
	if _, err := h.Hash(context.Background(), "x"); !hasCode(err, contracts.ErrResourceLimit) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h2 := NewHasher(cheap, 1, time.Second)
	h2.sem <- struct{}{}
	if _, _, err := h2.Verify(ctx, "", "x"); err == nil {
		t.Fatal("cancelled ctx")
	}
}

func TestPasswordAndUsernamePolicy(t *testing.T) {
	if CheckPassword("bob", "short") == nil || CheckPassword("bob", strings.Repeat("x", 257)) == nil ||
		CheckPassword("longusername", "LongUsername") == nil || CheckPassword("bob", "long enough pw") != nil {
		t.Fatal("password policy")
	}
	for _, ok := range []string{"a", "bob.smith", "ops@example", "x-1_2"} {
		if CheckUsername(ok) != nil {
			t.Error(ok)
		}
	}
	for _, bad := range []string{"", ".a", "A", "a b", strings.Repeat("a", 65), "-x"} {
		if CheckUsername(bad) == nil {
			t.Error(bad)
		}
	}
	if NormalizeUsername("  Bob ") != "bob" {
		t.Fatal("normalize")
	}
	p := GeneratePassword(20)
	if len(p) != 20 || strings.ContainsAny(p, "0O1lI") || GeneratePassword(20) == p {
		t.Fatal(p)
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(LimiterConfig{MaxEntries: 3})
	now := time.Unix(1000, 0)
	for i := 1; i <= 4; i++ {
		if locked, _ := l.Fail("u", now); locked {
			t.Fatalf("locked after %d", i)
		}
	}
	locked, d := l.Fail("u", now)
	if !locked || d != 30*time.Second {
		t.Fatal(locked, d)
	}
	if ok, rem := l.Locked("u", now.Add(10*time.Second)); !ok || rem != 20*time.Second {
		t.Fatal(ok, rem)
	}
	if _, d = l.Fail("u", now); d != time.Minute {
		t.Fatal("doubling", d)
	}
	for range 10 {
		_, d = l.Fail("u", now)
	}
	if d != 15*time.Minute {
		t.Fatal("cap", d)
	}
	if ok, _ := l.Locked("u", now.Add(16*time.Minute)); ok {
		t.Fatal("expired lockout")
	}
	l.Success("u")
	if ok, _ := l.Locked("u", now); ok {
		t.Fatal("success clears")
	}
	// IP bucket: 20 per 5 minutes
	for i := range 20 {
		if ok, _ := l.AllowIP("ip", now); !ok {
			t.Fatal("attempt", i)
		}
	}
	ok, wait := l.AllowIP("ip", now)
	if ok || wait <= 0 || wait > 16*time.Second {
		t.Fatal(ok, wait)
	}
	if ok, _ := l.AllowIP("ip", now.Add(15*time.Second)); !ok {
		t.Fatal("refill")
	}
	// bounded maps
	for _, k := range []string{"a", "b", "c", "d", "e"} {
		l.Fail(k, now)
		l.AllowIP(k, now)
	}
	if u, i := l.sizes(); u != 3 || i != 3 {
		t.Fatal(u, i)
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		method, pattern string
		want            Access
		explicit        bool
	}{
		{"GET", "GET /api/v1/health", accPublic, true},
		{"", "POST /api/v1/auth/login", accPublic, true},
		{"", "POST /api/v1/auth/providers/{id}/begin", accPublic, true},
		{"", "GET /api/v1/auth/me", accSelf, true},
		{"", "DELETE /api/v1/auth/me/passkeys/{id}", accSelf, true},
		{"", "GET /api/v1/auth/users", accAdmin, true},
		{"", "PATCH /api/v1/auth/users/{id}", accAdmin, true},
		{"", "GET /api/v1/devices", accViewer, true},
		{"HEAD", "/api/v1/files/content", accOperator, true},
		{"", "GET /api/v1/secrets/{id}", accAdmin, true},
		{"", "GET /api/v1/backups", accAdmin, true},
		{"", "POST /api/v1/search", accViewer, true},
		{"", "POST /api/v1/workflows/{id}/dry-run", accViewer, true},
		{"", "POST /api/v1/sessions/{id}/input", accOperator, true},
		{"", "PUT /api/v1/settings/general", accAdmin, true},
		{"", "POST /api/v1/network/tools/ping", accOperator, true},
		{"", "PUT /api/v1/network/interfaces/{name}/static", accAdmin, true},
		{"", "PUT /api/v1/adapters/{id}/serial-over-ip", accAdmin, true},
		{"", "PATCH /api/v1/adapters/{id}", accOperator, true},
		{"", "POST /api/v1/brand-new", accAdmin, false},
		{"GET", "/healthz", accPublic, true},
	}
	for _, c := range cases {
		got, ex := Classify(c.method, c.pattern)
		if got != c.want || ex != c.explicit {
			t.Errorf("%s %s: %+v %v", c.method, c.pattern, got, ex)
		}
	}
	if !globMatch("/a/**", "/a/b/c") || globMatch("/a/**", "/a") || globMatch("/a/*", "/a/b/c") || !globMatch("/a/*/c", "/a/{x}/c") {
		t.Fatal("glob")
	}
}

func TestRestrictionLists(t *testing.T) {
	if !passwordChangeAllowed("POST", "/api/v1/auth/me/password") || passwordChangeAllowed("GET", "/api/v1/auth/me/tokens") {
		t.Fatal("password change list")
	}
	if !enrollmentAllowed("GET", "/api/v1/auth/me/tokens") || enrollmentAllowed("POST", "/api/v1/auth/me/tokens") ||
		!enrollmentAllowed("POST", "/api/v1/auth/logout") || enrollmentAllowed("GET", "/api/v1/devices") {
		t.Fatal("enrollment list")
	}
}

func TestAuthorizer(t *testing.T) {
	op := contracts.Principal{UserID: "u", Role: contracts.RoleOperator, Source: contracts.SourceWeb}
	vw := contracts.Principal{UserID: "u", Role: contracts.RoleViewer, Source: contracts.SourceREST}
	anon := contracts.Principal{Name: "anonymous", Source: contracts.SourceREST}
	a := Authorizer{}
	cases := []struct {
		p      contracts.Principal
		action string
		ok     bool
	}{
		{op, "sessions.input", true},
		{vw, "sessions.input", false},
		{vw, "sessions.list", true},
		{op, "secrets.list", false},
		{op, "sessions.open_shell", false},
		{contracts.Principal{UserID: "u", Role: contracts.RoleAdmin}, "sessions.open_shell", true},
		{vw, "mcp.tools/call", true},
		{anon, "system.health", true},
		{anon, "devices.list", false},
		{contracts.Principal{Source: contracts.SourceWorkflow}, "sessions.input", true},
		{contracts.Principal{Source: contracts.SourceMCP}, "sessions.list", false},
	}
	for _, c := range cases {
		if err := a.Allow(c.p, c.action, "x"); (err == nil) != c.ok {
			t.Errorf("%+v %s: %v", c.p, c.action, err)
		}
	}
	if (Authorizer{Disabled: true}).Allow(anon, "secrets.delete", "x") != nil {
		t.Fatal("disabled")
	}
	err := a.Allow(vw, "devices.create", "x").(*contracts.Error)
	if err.Details["required_role"] != "operator" {
		t.Fatal(err)
	}
}

func TestAPITokenFormat(t *testing.T) {
	id, tok, h := newAPIToken()
	gid, sec, ok := parseAPIToken(tok)
	if !ok || gid != id || len(id) != 12 || hashHex([]byte(sec)) != h {
		t.Fatal(tok)
	}
	for _, bad := range []string{"", "csd_", "abc_" + tok[4:], "csd_ABCDEFGHIJKL_" + sec, "csd_abcdefghijkl-" + sec, "csd_abcdefghijkl_short",
		"csd_abcdefgh1jkl_" + sec} {
		if _, _, ok := parseAPIToken(bad); ok {
			t.Error(bad)
		}
	}
}

func TestTokens(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u := f.user("op", contracts.RoleOperator)
	id := &Identity{User: u, Role: u.Role}
	if _, err := f.svc.CreateToken(ctx, id, "x", contracts.RoleAdmin, 0); !hasCode(err, contracts.ErrInvalid) {
		t.Fatal("role above own accepted", err)
	}
	for _, bad := range []struct {
		name string
		role contracts.Role
		days int
	}{{"", "", 0}, {"a\x01", "", 0}, {"x", "root", 0}, {"x", "", -1}, {"x", "", 4000}} {
		if _, err := f.svc.CreateToken(ctx, id, bad.name, bad.role, bad.days); !hasCode(err, contracts.ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	it, err := f.svc.CreateToken(ctx, id, "ci", contracts.RoleViewer, 1)
	if err != nil || it.Token == "" || it.Role != "viewer" || it.ExpiresAt == nil {
		t.Fatal(it, err)
	}
	got, err := f.svc.AuthenticateToken(ctx, it.Token)
	if err != nil || got.Role != contracts.RoleViewer || got.Method != contracts.AuthToken {
		t.Fatal(got, err)
	}
	// effective role = min(token, user): demote the user below the token
	full, _ := f.svc.CreateToken(ctx, id, "full", "", 0)
	v := contracts.RoleViewer
	if _, err := f.svc.UpdateUser(ctx, u.ID, UserPatch{Role: &v}); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.svc.AuthenticateToken(ctx, full.Token); got.Role != contracts.RoleViewer {
		t.Fatal("token role not capped", got.Role)
	}
	// last_used throttled
	f.clk.add(30 * time.Second)
	_, _ = f.svc.AuthenticateToken(ctx, it.Token)
	tk, _ := f.svc.Store().GetToken(ctx, it.ID)
	first := tk.LastUsedAt
	f.clk.add(2 * time.Minute)
	_, _ = f.svc.AuthenticateToken(ctx, it.Token)
	tk, _ = f.svc.Store().GetToken(ctx, it.ID)
	if !tk.LastUsedAt.After(first) {
		t.Fatal("last used not updated")
	}
	// expiry
	f.clk.add(25 * time.Hour)
	if _, err := f.svc.AuthenticateToken(ctx, it.Token); !hasCode(err, contracts.ErrUnauthenticated) {
		t.Fatal("expired token accepted")
	}
	// wrong secret, unknown id
	if _, err := f.svc.AuthenticateToken(ctx, full.Token[:17]+strings.Repeat("A", 43)); err == nil {
		t.Fatal("wrong secret")
	}
	if _, err := f.svc.AuthenticateToken(ctx, "csd_aaaaaaaaaaaa_"+strings.Repeat("A", 43)); err == nil {
		t.Fatal("unknown id")
	}
	items, _ := f.svc.ListTokens(ctx, u.ID)
	if len(items) != 2 || items[0].Token != "" {
		t.Fatal(items)
	}
	if err := f.svc.RevokeToken(ctx, id, full.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.AuthenticateToken(ctx, full.Token); err == nil {
		t.Fatal("revoked token accepted")
	}
	if err := f.svc.RevokeToken(ctx, id, full.ID); !hasCode(err, contracts.ErrNotFound) {
		t.Fatal(err)
	}
	// bound
	for i := len(items) - 1; i < MaxTokensPerUser; i++ {
		if _, err := f.svc.CreateToken(ctx, id, "n", "", 0); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := f.svc.CreateToken(ctx, id, "n", "", 0); !hasCode(err, contracts.ErrResourceLimit) {
		t.Fatal("token bound", err)
	}
	// disabled user: tokens revoked
	dis := true
	if _, err := f.svc.UpdateUser(ctx, u.ID, UserPatch{Disabled: &dis}); err != nil {
		t.Fatal(err)
	}
	if n, _ := f.svc.Store().CountTokens(ctx, u.ID); n != 0 {
		t.Fatal("tokens of disabled user kept")
	}
}

func TestSessionsLifecycle(t *testing.T) {
	f := newFixture(t, func(o *Options) { o.IdleTimeout = time.Hour; o.MaxLifetime = 3 * time.Hour })
	ctx := context.Background()
	u := f.user("sam", contracts.RoleViewer)
	res, err := f.svc.Login(ctx, "", "SAM", testPW, SessionMeta{Remote: "192.0.2.1", UserAgent: strings.Repeat("u", 400)})
	if err != nil || res.Status != "ok" {
		t.Fatal(res, err)
	}
	if len(res.Session.UserAgent) != 256 {
		t.Fatal("user agent not clipped")
	}
	id, err := f.svc.AuthenticateSession(ctx, res.Cookie)
	if err != nil || id.User.ID != u.ID || id.Method != contracts.AuthPassword {
		t.Fatal(id, err)
	}
	// activity keeps it alive past the idle timeout, the absolute limit ends it
	for range 3 {
		f.clk.add(50 * time.Minute)
		if _, err := f.svc.AuthenticateSession(ctx, res.Cookie); err != nil {
			t.Fatal("active session ended", err)
		}
	}
	f.clk.add(50 * time.Minute)
	if _, err := f.svc.AuthenticateSession(ctx, res.Cookie); err == nil {
		t.Fatal("absolute lifetime ignored")
	}
	// idle timeout
	res, _ = f.svc.Login(ctx, "local", "sam", testPW, SessionMeta{})
	f.clk.add(61 * time.Minute)
	if _, err := f.svc.AuthenticateSession(ctx, res.Cookie); err == nil {
		t.Fatal("idle session accepted")
	}
	if _, err := f.svc.AuthenticateSession(ctx, "garbage"); err == nil {
		t.Fatal("garbage cookie")
	}
	// bound: 33rd evicts the oldest
	var first string
	for i := range MaxSessionsPerUser + 1 {
		r, err := f.svc.Login(ctx, "", "sam", testPW, SessionMeta{})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = r.Cookie
		}
		f.clk.add(time.Millisecond)
		f.svc.limiter = NewLimiter(LimiterConfig{}) // keep the IP bucket out of this test
	}
	ss, _ := f.svc.Store().ListSessions(ctx, u.ID)
	if len(ss) != MaxSessionsPerUser {
		t.Fatal(len(ss))
	}
	if _, err := f.svc.AuthenticateSession(ctx, first); err == nil {
		t.Fatal("oldest session not evicted")
	}
	// prune
	f.clk.add(4 * time.Hour)
	if n, err := f.svc.Store().PruneSessions(ctx, f.clk.now(), f.clk.now().Add(-time.Hour)); err != nil || n != int64(MaxSessionsPerUser) {
		t.Fatal(n, err)
	}
	// unknown provider
	if _, err := f.svc.Login(ctx, "ldap", "sam", testPW, SessionMeta{}); !hasCode(err, contracts.ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := f.svc.Login(ctx, "", "", testPW, SessionMeta{}); !hasCode(err, contracts.ErrUnauthenticated) {
		t.Fatal(err)
	}
}

func TestLoginBruteForce(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.user("vic", contracts.RoleViewer)
	m := SessionMeta{Remote: "192.0.2.7"}
	for i := range 5 {
		if _, err := f.svc.Login(ctx, "", "vic", "wrong password", m); !hasCode(err, contracts.ErrUnauthenticated) {
			t.Fatal(i, err)
		}
	}
	_, err := f.svc.Login(ctx, "", "vic", testPW, m)
	ce, _ := err.(*contracts.Error)
	if ce == nil || ce.Code != contracts.ErrResourceLimit || ce.Details["retry_after_s"].(int) != 30 {
		t.Fatalf("lockout: %v", err)
	}
	if !f.ev.has("auth.locked_out") || !f.ev.has("auth.login_failed") {
		t.Fatal(f.ev.types())
	}
	f.clk.add(31 * time.Second)
	if _, err := f.svc.Login(ctx, "", "vic", testPW, m); err != nil {
		t.Fatal("after lockout", err)
	}
	// unknown users: same generic error, still counted
	if _, err := f.svc.Login(ctx, "", "nobody", "whatever pw", m); !hasCode(err, contracts.ErrUnauthenticated) {
		t.Fatal(err)
	}
	// IP bucket (20 / 5 min) across usernames; rejected attempts are audited at most once a minute
	var last error
	for range 40 {
		_, last = f.svc.Login(ctx, "", "spray", "whatever pw", SessionMeta{Remote: "198.51.100.1"})
	}
	if !hasCode(last, contracts.ErrResourceLimit) {
		t.Fatal("ip bucket", last)
	}
	limited := 0
	for _, e := range f.ev.evs {
		if e.Data["reason"] == "ip_rate_limited" {
			limited++
		}
	}
	if limited != 1 {
		t.Fatalf("rate-limited attempts audited %d times", limited)
	}
	// disabled user cannot log in
	u := f.user("dis", contracts.RoleViewer)
	d := true
	_, _ = f.svc.UpdateUser(ctx, u.ID, UserPatch{Disabled: &d})
	if _, err := f.svc.Login(ctx, "", "dis", testPW, SessionMeta{Remote: "192.0.2.99"}); !hasCode(err, contracts.ErrUnauthenticated) {
		t.Fatal(err)
	}
}

func TestPasswordChangeAndRehash(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u := f.user("pat", contracts.RoleViewer)
	a, _ := f.svc.Login(ctx, "", "pat", testPW, SessionMeta{})
	b, _ := f.svc.Login(ctx, "", "pat", testPW, SessionMeta{})
	id, _ := f.svc.AuthenticateSession(ctx, a.Cookie)
	if err := f.svc.ChangePassword(ctx, id, "bad", "new password 123"); !hasCode(err, contracts.ErrUnauthenticated) {
		t.Fatal(err)
	}
	if _, err := f.svc.AuthenticateSession(ctx, a.Cookie); err != nil {
		t.Fatal("wrong current password must not revoke the session")
	}
	if err := f.svc.ChangePassword(ctx, id, testPW, "short"); !hasCode(err, contracts.ErrInvalid) {
		t.Fatal(err)
	}
	if err := f.svc.ChangePassword(ctx, id, testPW, testPW); !hasCode(err, contracts.ErrInvalid) {
		t.Fatal(err)
	}
	if err := f.svc.ChangePassword(ctx, id, testPW, "new password 123"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.AuthenticateSession(ctx, a.Cookie); err != nil {
		t.Fatal("current session revoked")
	}
	if _, err := f.svc.AuthenticateSession(ctx, b.Cookie); err == nil {
		t.Fatal("other session kept")
	}
	if !f.ev.has("auth.password_changed") {
		t.Fatal("audit")
	}
	// rehash with stronger parameters on login
	f.svc.hasher.Params = Argon2Params{Memory: 128, Time: 1, Threads: 1, KeyLen: 32, SaltLen: 16}
	f.svc.local.Hasher = f.svc.hasher
	if _, err := f.svc.Login(ctx, "", "pat", "new password 123", SessionMeta{}); err != nil {
		t.Fatal(err)
	}
	got, _ := f.svc.Store().GetUser(ctx, u.ID)
	if !strings.Contains(got.PasswordHash, "m=128") {
		t.Fatal("not rehashed", got.PasswordHash)
	}
	// reverify on a token identity is refused
	if err := f.svc.ReverifyPassword(ctx, &Identity{User: got}, "x"); !hasCode(err, contracts.ErrConflict) {
		t.Fatal(err)
	}
}

func TestUserAdmin(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	admin := f.user("root1", contracts.RoleAdmin)
	u, pw, err := f.svc.CreateUser(ctx, "Newbie", "New Bie", contracts.RoleOperator, "")
	if err != nil || pw == "" || len(pw) != 20 || !u.MustChangePassword || u.Username != "newbie" {
		t.Fatal(u, pw, err)
	}
	if _, _, err := f.svc.CreateUser(ctx, "newbie", "", contracts.RoleViewer, testPW); !hasCode(err, contracts.ErrConflict) {
		t.Fatal("duplicate", err)
	}
	for _, bad := range []struct {
		name, disp, pw string
		role           contracts.Role
	}{{"Bad Name", "", "", "viewer"}, {"ok", "", "", "root"}, {"ok", strings.Repeat("d", 129), "", "viewer"}, {"ok", "", "short", "viewer"}} {
		if _, _, err := f.svc.CreateUser(ctx, bad.name, bad.disp, bad.role, bad.pw); !hasCode(err, contracts.ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	// last admin protection: demote, disable, delete
	op := contracts.RoleOperator
	if _, err := f.svc.UpdateUser(ctx, admin.ID, UserPatch{Role: &op}); err != ErrLastAdmin {
		t.Fatal("demote last admin", err)
	}
	d := true
	if _, err := f.svc.UpdateUser(ctx, admin.ID, UserPatch{Disabled: &d}); err != ErrLastAdmin {
		t.Fatal("disable last admin", err)
	}
	if err := f.svc.DeleteUser(ctx, admin.ID); err != ErrLastAdmin {
		t.Fatal("delete last admin", err)
	}
	// with a second admin it works
	adm := contracts.RoleAdmin
	name := "Boss"
	if _, err := f.svc.UpdateUser(ctx, u.ID, UserPatch{Role: &adm, DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.UpdateUser(ctx, admin.ID, UserPatch{Role: &op}); err != nil {
		t.Fatal(err)
	}
	// concurrent demotion of the two remaining admins: exactly one may win
	third := f.user("third", contracts.RoleAdmin)
	if _, err := f.svc.UpdateUser(ctx, admin.ID, UserPatch{Role: &adm}); err != nil {
		t.Fatal(err)
	}
	_ = third
	if err := f.svc.DeleteUser(ctx, third.ID); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, id := range []string{u.ID, admin.ID} {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := f.svc.UpdateUser(ctx, id, UserPatch{Role: &op}); errs <- err }()
	}
	wg.Wait()
	close(errs)
	var won, lost int
	for err := range errs {
		switch err {
		case nil:
			won++
		case ErrLastAdmin:
			lost++
		default:
			t.Fatal(err)
		}
	}
	if won != 1 || lost != 1 {
		t.Fatalf("won %d lost %d", won, lost)
	}
	// restore: the winner was demoted; make u admin again for the rest
	if _, err := f.svc.UpdateUser(ctx, u.ID, UserPatch{Role: &adm}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.UpdateUser(ctx, admin.ID, UserPatch{Role: &op}); err != nil {
		t.Fatal(err)
	}
	bad := contracts.Role("root")
	if _, err := f.svc.UpdateUser(ctx, u.ID, UserPatch{Role: &bad}); !hasCode(err, contracts.ErrInvalid) {
		t.Fatal(err)
	}
	long := strings.Repeat("x", 200)
	if _, err := f.svc.UpdateUser(ctx, u.ID, UserPatch{DisplayName: &long}); !hasCode(err, contracts.ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := f.svc.UpdateUser(ctx, "nope", UserPatch{}); !hasCode(err, contracts.ErrNotFound) {
		t.Fatal(err)
	}
	// reset password
	gen, err := f.svc.ResetPassword(ctx, admin.ID, "", true)
	if err != nil || gen == "" {
		t.Fatal(err)
	}
	if _, err := f.svc.ResetPassword(ctx, admin.ID, "short", true); !hasCode(err, contracts.ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := f.svc.ResetPassword(ctx, "nope", "", true); !hasCode(err, contracts.ErrNotFound) {
		t.Fatal(err)
	}
	users, err := f.svc.ListUsers(ctx)
	if err != nil || len(users) != 2 || users[0].Username != "newbie" || !users[1].MustChangePassword {
		t.Fatal(users, err)
	}
	if err := f.svc.DeleteUser(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.DeleteUser(ctx, admin.ID); !hasCode(err, contracts.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := f.svc.ResetPasskeys(ctx, "nope"); err == nil {
		t.Fatal("reset passkeys unknown")
	}
	if n, err := f.svc.RevokeSessions(ctx, u.ID); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	for _, typ := range []string{"auth.user_created", "auth.user_updated", "auth.user_deleted"} {
		if !f.ev.has(typ) {
			t.Error("missing event", typ)
		}
	}
}

func TestBootstrap(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	pw, err := f.svc.Bootstrap(ctx)
	if err != nil || len(pw) != 20 {
		t.Fatal(pw, err)
	}
	u, _ := f.svc.Store().GetUserByName(ctx, "admin")
	if u.Role != contracts.RoleAdmin || !u.MustChangePassword {
		t.Fatal(u)
	}
	if again, err := f.svc.Bootstrap(ctx); err != nil || again != "" {
		t.Fatal("bootstrap must be a no-op with an enabled admin", again, err)
	}
	// admin demoted by someone (another admin) then removed: bootstrap re-enables it
	other := f.user("other", contracts.RoleAdmin)
	d := true
	if _, err := f.svc.UpdateUser(ctx, u.ID, UserPatch{Disabled: &d}); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Store().inTx(ctx, func(c q) error {
		_, err := c.exec(ctx, "UPDATE users SET disabled = 1 WHERE id = ?", other.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	pw2, err := f.svc.Bootstrap(ctx)
	if err != nil || pw2 == "" || pw2 == pw {
		t.Fatal(pw2, err)
	}
	u, _ = f.svc.Store().GetUserByName(ctx, "admin")
	if u.Disabled || u.Role != contracts.RoleAdmin {
		t.Fatal(u)
	}
	if _, err := f.svc.Login(ctx, "", "admin", pw2, SessionMeta{}); err != nil {
		t.Fatal(err)
	}
}

func TestNewRequiresDB(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("no db")
	}
	f := newFixture(t, func(o *Options) { o.Disabled = true; o.Hasher = nil; o.Now = nil; o.WebPorts = nil; o.Events = nil })
	if !f.svc.Disabled() {
		t.Fatal("disabled")
	}
	if i, l := f.svc.Timeouts(); i != 8*time.Hour || l != 168*time.Hour {
		t.Fatal(i, l)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f.svc.Run(ctx) // returns after one prune
	f.svc.audit(context.Background(), "x", "", "", nil)
}
