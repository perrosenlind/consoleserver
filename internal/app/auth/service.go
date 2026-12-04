// Package auth implements login and authorization for csd-app (ADR-028):
// local users with argon2id passwords, passkeys (WebAuthn), web sessions,
// API tokens, roles, the central route-policy table and the request
// middleware that resolves the authenticated Principal.
package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// Settings keys in the shared settings table.
const (
	SettingWebAuthn = "auth.webauthn"
	SettingPolicy   = "auth.policy"
)

// CookieName is the web session cookie.
const CookieName = "csd_session"

// Timing constants (ADR-028).
const (
	touchInterval   = time.Minute      // last_seen / last_used write throttle
	freshWindow     = 15 * time.Minute // passkey deletion needs a session re-verified within this
	bootstrapPwdLen = 20
)

// Publisher receives audit events (category "auth").
type Publisher interface {
	Publish(ctx context.Context, ev contracts.Event) (contracts.Event, error)
}

// SettingsStore is the key/value settings table (db.SettingsRepo).
type SettingsStore interface {
	Get(ctx context.Context, key string, out any) error
	Set(ctx context.Context, key string, v any) error
}

// Options configure a Service.
type Options struct {
	DB          *db.DB
	Settings    SettingsStore // default DB.Settings()
	Events      Publisher     // optional
	Logger      *slog.Logger
	IdleTimeout time.Duration // default 8h
	MaxLifetime time.Duration // default 168h
	// Disabled turns authentication off (config app.auth.disabled).
	Disabled bool
	// Hasher overrides the password hasher (tests use cheap parameters).
	Hasher *Hasher
	// Limiter overrides brute-force limits.
	Limiter LimiterConfig
	// WebPorts returns the ports of the web listeners; used to derive the
	// default WebAuthn origins.
	WebPorts func() []int
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Service is the authentication service.
type Service struct {
	store      *Store
	settings   SettingsStore
	events     Publisher
	log        *slog.Logger
	idle, life time.Duration
	disabled   bool
	hasher     *Hasher
	limiter    *Limiter
	local      LocalProvider
	ceremonies *ceremonies
	webPorts   func() []int
	now        func() time.Time

	// rejectAudit throttles audit events for rejected (rate-limited)
	// attempts to one per key and minute, so a spraying client cannot drive
	// event writes at its own request rate.
	rejectMu    sync.Mutex
	rejectAudit *lru[time.Time]
}

// New builds the service.
func New(o Options) (*Service, error) {
	if o.DB == nil {
		return nil, errors.New("auth: DB is required")
	}
	if o.Settings == nil {
		o.Settings = o.DB.Settings()
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = 8 * time.Hour
	}
	if o.MaxLifetime <= 0 {
		o.MaxLifetime = 7 * 24 * time.Hour
	}
	if o.Hasher == nil {
		o.Hasher = NewHasher(DefaultArgon2, 2, 5*time.Second)
	}
	if o.Now == nil {
		o.Now = contracts.Now
	}
	if o.WebPorts == nil {
		o.WebPorts = func() []int { return nil }
	}
	s := &Service{store: NewStore(o.DB), settings: o.Settings, events: o.Events, log: o.Logger.With("component", "auth"),
		idle: o.IdleTimeout, life: o.MaxLifetime, disabled: o.Disabled, hasher: o.Hasher, limiter: NewLimiter(o.Limiter),
		ceremonies: newCeremonies(1024, 5*time.Minute), webPorts: o.WebPorts, now: o.Now, rejectAudit: newLRU[time.Time](4096)}
	s.local = LocalProvider{Store: s.store, Hasher: s.hasher, Rehash: s.rehash}
	if s.disabled {
		s.log.Warn("AUTHENTICATION IS DISABLED (app.auth.disabled): every request is treated as an admin. Lab use only.")
	}
	return s, nil
}

// Store returns the persistence layer.
func (s *Service) Store() *Store { return s.store }

// Disabled reports whether authentication is turned off.
func (s *Service) Disabled() bool { return s.disabled }

// Timeouts returns the session idle timeout and absolute lifetime.
func (s *Service) Timeouts() (idle, life time.Duration) { return s.idle, s.life }

// Run prunes expired sessions periodically until ctx ends.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		if n, err := s.store.PruneSessions(ctx, s.now(), s.now().Add(-s.idle)); err != nil && ctx.Err() == nil {
			s.log.Warn("prune sessions", "err", err)
		} else if n > 0 {
			s.log.Debug("pruned expired sessions", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Service) rehash(ctx context.Context, userID, password string) {
	h, err := s.hasher.Hash(ctx, password)
	if err != nil {
		return
	}
	if _, err := s.store.UpdateUser(ctx, userID, func(u *User) error { u.PasswordHash = h; return nil }); err != nil {
		s.log.Warn("password rehash", "err", err)
	}
}

// audit publishes an auth event. Passwords and tokens never appear here.
func (s *Service) audit(ctx context.Context, typ, severity, msg string, data map[string]any) {
	if s.events == nil {
		return
	}
	if severity == "" {
		severity = "info"
	}
	ev := contracts.Event{TS: s.now(), Severity: severity, Category: "auth", Type: typ, Message: msg, Data: data}
	if p, ok := principalFrom(ctx); ok {
		ev.Source = p.Source
		if data != nil {
			if _, set := data["actor"]; !set && p.Name != "" {
				data["actor"] = p.Name
			}
		}
	}
	if _, err := s.events.Publish(context.WithoutCancel(ctx), ev); err != nil {
		s.log.Warn("publish auth event", "type", typ, "err", err)
	}
}

// ---- secrets ----

func hashHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// newSessionToken returns a cookie value and its stored hash.
func newSessionToken() (string, string) {
	t := b64.EncodeToString(randomBytes(32))
	return t, hashHex([]byte(t))
}

var tokenIDEnc = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// newAPIToken returns id, the full token string and the secret hash.
func newAPIToken() (id, token, hash string) {
	id = tokenIDEnc.EncodeToString(randomBytes(8))[:12]
	secret := b64.EncodeToString(randomBytes(32))
	return id, "csd_" + id + "_" + secret, hashHex([]byte(secret))
}

// parseAPIToken splits "csd_<id>_<secret>".
func parseAPIToken(t string) (id, secret string, ok bool) {
	rest, found := strings.CutPrefix(t, "csd_")
	if !found || len(rest) < 14 || rest[12] != '_' {
		return "", "", false
	}
	id, secret = rest[:12], rest[13:]
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= '2' && r <= '7') {
			return "", "", false
		}
	}
	if len(secret) < 32 || len(secret) > 64 {
		return "", "", false
	}
	return id, secret, true
}

// remoteIP returns the host part of r.RemoteAddr.
func remoteIP(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

func isNotFound(err error) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) && ce.Code == contracts.ErrNotFound
}

// ---- request authentication ----

// Identity is an authenticated caller.
type Identity struct {
	User    User
	Session *Session // web session (nil for tokens)
	Token   *Token   // API token (nil for sessions)
	Role    contracts.Role
	Method  contracts.AuthMethod
}

var errUnauth = contracts.Errf(contracts.ErrUnauthenticated, "authentication required")

// AuthenticateRequest resolves the caller of r. With an Authorization
// header only the bearer token is considered (never the cookie); the
// cookie is ignored when allowCookie is false (/mcp). It returns
// ErrUnauthenticated when there are no or invalid credentials.
func (s *Service) AuthenticateRequest(ctx context.Context, r *http.Request, allowCookie bool) (*Identity, error) {
	if h := r.Header.Get("Authorization"); h != "" {
		scheme, tok, _ := strings.Cut(h, " ")
		if !strings.EqualFold(scheme, "Bearer") {
			return nil, errUnauth
		}
		return s.AuthenticateToken(ctx, strings.TrimSpace(tok))
	}
	if !allowCookie {
		return nil, errUnauth
	}
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" || len(c.Value) > 128 {
		return nil, errUnauth
	}
	return s.AuthenticateSession(ctx, c.Value)
}

// AuthenticateSession validates a session cookie value.
func (s *Service) AuthenticateSession(ctx context.Context, cookie string) (*Identity, error) {
	se, u, err := s.store.SessionByHash(ctx, hashHex([]byte(cookie)))
	if isNotFound(err) {
		return nil, errUnauth
	}
	if err != nil {
		return nil, err
	}
	now := s.now()
	if u.Disabled || !now.Before(se.ExpiresAt) || now.Sub(se.LastSeenAt) > s.idle {
		_ = s.store.DeleteSession(ctx, "", se.ID)
		return nil, errUnauth
	}
	if now.Sub(se.LastSeenAt) >= touchInterval {
		if err := s.store.TouchSession(ctx, se.ID, now); err != nil {
			s.log.Warn("touch session", "err", err)
		}
		se.LastSeenAt = now
	}
	return &Identity{User: u, Session: &se, Role: u.Role, Method: se.AuthMethod}, nil
}

// AuthenticateToken validates an API token.
func (s *Service) AuthenticateToken(ctx context.Context, tok string) (*Identity, error) {
	id, secret, ok := parseAPIToken(tok)
	if !ok {
		return nil, errUnauth
	}
	t, err := s.store.GetToken(ctx, id)
	if isNotFound(err) {
		_ = subtle.ConstantTimeCompare([]byte(hashHex([]byte(secret))), []byte(hashHex(nil)))
		return nil, errUnauth
	}
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(hashHex([]byte(secret))), []byte(t.SecretHash)) != 1 {
		return nil, errUnauth
	}
	now := s.now()
	if !t.ExpiresAt.IsZero() && !now.Before(t.ExpiresAt) {
		return nil, errUnauth
	}
	u, err := s.store.GetUser(ctx, t.UserID)
	if err != nil {
		if isNotFound(err) {
			return nil, errUnauth
		}
		return nil, err
	}
	if u.Disabled {
		return nil, errUnauth
	}
	if now.Sub(t.LastUsedAt) >= touchInterval {
		if err := s.store.TouchToken(ctx, t.ID, now); err != nil {
			s.log.Warn("touch token", "err", err)
		}
		t.LastUsedAt = now
	}
	return &Identity{User: u, Token: &t, Role: minRole(t.Role, u.Role), Method: contracts.AuthToken}, nil
}

func minRole(a, b contracts.Role) contracts.Role {
	if a.Rank() == 0 || b.Rank() == 0 {
		return ""
	}
	if a.Rank() < b.Rank() {
		return a
	}
	return b
}

// Principal builds the request principal for an identity on top of the
// base principal (source and client id from authz.Resolve).
func (id *Identity) Principal(base contracts.Principal) contracts.Principal {
	base.Name = id.User.Username
	base.UserID = id.User.ID
	base.Role = id.Role
	base.AuthMethod = id.Method
	base.Provider = id.User.Provider
	return base
}

// ---- sessions ----

// SessionMeta describes the client that logs in.
type SessionMeta struct {
	Remote    string
	UserAgent string
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// startSession creates a session for u and returns the cookie value.
func (s *Service) startSession(ctx context.Context, u User, m contracts.AuthMethod, enroll bool, meta SessionMeta) (string, *Session, error) {
	tok, h := newSessionToken()
	now := s.now()
	se := &Session{TokenHash: h, UserID: u.ID, AuthMethod: m, EnrollmentRequired: enroll, Remote: clip(meta.Remote, 128),
		UserAgent: clip(meta.UserAgent, 256), CreatedAt: now, LastSeenAt: now, FreshAt: now, ExpiresAt: now.Add(s.life)}
	if err := s.store.CreateSession(ctx, se); err != nil {
		return "", nil, err
	}
	if err := s.store.SetLastLogin(ctx, u.ID, now); err != nil {
		s.log.Warn("last login", "err", err)
	}
	s.audit(ctx, "auth.login", "info", "user "+u.Username+" logged in",
		map[string]any{"username": u.Username, "method": string(m), "provider": u.Provider, "remote": meta.Remote})
	return tok, se, nil
}

// Logout ends a session.
func (s *Service) Logout(ctx context.Context, id *Identity) error {
	if id == nil || id.Session == nil {
		return nil
	}
	if err := s.store.DeleteSession(ctx, "", id.Session.ID); err != nil && !isNotFound(err) {
		return err
	}
	s.audit(ctx, "auth.logout", "info", "user "+id.User.Username+" logged out", map[string]any{"username": id.User.Username})
	return nil
}

// SetCookie writes the session cookie (browser-session cookie, no Max-Age).
func SetCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: token, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode})
}

// ClearCookie expires the session cookie.
func ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

// ---- policy settings ----

// Policy is the second-factor policy (settings key auth.policy).
type Policy struct {
	RequirePasskey string `json:"require_passkey"` // off | admins | all
}

// Policy returns the stored policy (default off).
func (s *Service) Policy(ctx context.Context) Policy {
	var p Policy
	if err := s.settings.Get(ctx, SettingPolicy, &p); err != nil && !isNotFound(err) {
		s.log.Warn("auth policy", "err", err)
	}
	switch p.RequirePasskey {
	case "admins", "all":
	default:
		p.RequirePasskey = "off"
	}
	return p
}

func (p Policy) applies(u User) bool {
	return p.RequirePasskey == "all" || p.RequirePasskey == "admins" && u.Role == contracts.RoleAdmin
}

// ---- password login ----

// LoginResult is the outcome of a password login.
type LoginResult struct {
	Status      string // "ok" | "passkey_required"
	User        User
	Cookie      string
	Session     *Session
	CeremonyID  string
	Options     any
	PasskeyUsed bool
}

func retryErr(msg string, d time.Duration) error {
	secs := max(1, int(d.Seconds()+0.999))
	return &contracts.Error{Code: contracts.ErrResourceLimit, Message: msg, Details: map[string]any{"retry_after_s": secs}}
}

var errBadLogin = contracts.Errf(contracts.ErrUnauthenticated, "invalid username or password")

// auditRejected reports whether a rejected attempt for key should be
// audited (at most once per minute per key).
func (s *Service) auditRejected(key string) bool {
	s.rejectMu.Lock()
	defer s.rejectMu.Unlock()
	now := s.now()
	if last, ok := s.rejectAudit.get(key); ok && now.Sub(last) < time.Minute {
		return false
	}
	s.rejectAudit.put(key, now)
	return true
}

// checkIP consumes one attempt for ip.
func (s *Service) checkIP(ctx context.Context, ip string) error {
	if ok, wait := s.limiter.AllowIP(ip, s.now()); !ok {
		if s.auditRejected("ip:" + ip) {
			s.audit(ctx, "auth.login_failed", "warning", "too many login attempts from "+ip,
				map[string]any{"reason": "ip_rate_limited", "remote": ip})
		}
		return retryErr("too many login attempts; retry later", wait)
	}
	return nil
}

// Login verifies a password and either starts a session or asks for the
// passkey second factor.
func (s *Service) Login(ctx context.Context, provider, username, password string, meta SessionMeta) (*LoginResult, error) {
	if provider != "" && provider != ProviderLocal {
		return nil, &contracts.Error{Code: contracts.ErrInvalid, Message: "unknown identity provider", Details: map[string]any{"field": "provider"}}
	}
	name := NormalizeUsername(username)
	if name == "" || len(name) > 256 || len(password) > 4*MaxPasswordLen {
		return nil, errBadLogin
	}
	if err := s.checkIP(ctx, meta.Remote); err != nil {
		return nil, err
	}
	if locked, wait := s.limiter.Locked(name, s.now()); locked {
		if s.auditRejected("user:" + name) {
			s.audit(ctx, "auth.login_failed", "warning", "login attempt for locked-out user "+name,
				map[string]any{"username": name, "reason": "locked_out", "remote": meta.Remote})
		}
		return nil, retryErr("too many failed logins for this user; retry later", wait)
	}
	ident, err := s.local.Authenticate(ctx, name, password)
	if err != nil {
		if !errors.Is(err, ErrBadCredentials) {
			return nil, err
		}
		s.loginFailed(ctx, name, "bad_credentials", meta.Remote)
		return nil, errBadLogin
	}
	s.limiter.Success(name)
	u, err := s.store.GetUserByName(ctx, ident.Username)
	if err != nil {
		return nil, err
	}
	pol := s.Policy(ctx)
	wa, waErr := s.webAuthn(ctx)
	if pol.applies(u) && waErr == nil {
		n, err := s.store.CountPasskeys(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		if n > 0 {
			cid, opts, err := s.beginSecondFactor(ctx, wa, u)
			if err != nil {
				return nil, err
			}
			return &LoginResult{Status: "passkey_required", User: u, CeremonyID: cid, Options: opts}, nil
		}
		tok, se, err := s.startSession(ctx, u, contracts.AuthPassword, true, meta)
		if err != nil {
			return nil, err
		}
		return &LoginResult{Status: "ok", User: u, Cookie: tok, Session: se}, nil
	}
	tok, se, err := s.startSession(ctx, u, contracts.AuthPassword, false, meta)
	if err != nil {
		return nil, err
	}
	return &LoginResult{Status: "ok", User: u, Cookie: tok, Session: se}, nil
}

func (s *Service) loginFailed(ctx context.Context, name, reason, remote string) {
	s.audit(ctx, "auth.login_failed", "warning", "failed login for "+name,
		map[string]any{"username": name, "reason": reason, "remote": remote})
	if locked, d := s.limiter.Fail(name, s.now()); locked {
		s.audit(ctx, "auth.locked_out", "warning", "user "+name+" locked out after repeated failed logins",
			map[string]any{"username": name, "lockout_s": int(d.Seconds()), "remote": remote})
	}
}

// ---- password change / reverify ----

// ChangePassword changes the caller's own password and revokes their
// other sessions.
func (s *Service) ChangePassword(ctx context.Context, id *Identity, current, next string) error {
	u := id.User
	if u.Provider != ProviderLocal {
		return contracts.Errf(contracts.ErrConflict, "this account's password is managed by "+u.Provider)
	}
	if locked, wait := s.limiter.Locked(u.Username, s.now()); locked {
		return retryErr("too many failed attempts; retry later", wait)
	}
	ok, _, err := s.hasher.Verify(ctx, u.PasswordHash, current)
	if err != nil {
		return err
	}
	if !ok {
		s.loginFailed(ctx, u.Username, "bad_current_password", "")
		return &contracts.Error{Code: contracts.ErrUnauthenticated, Message: "current password is incorrect",
			Details: map[string]any{"field": "current_password"}}
	}
	if err := CheckPassword(u.Username, next); err != nil {
		return err
	}
	if current == next {
		return &contracts.Error{Code: contracts.ErrInvalid, Message: "the new password must differ from the current one",
			Details: map[string]any{"field": "new_password"}}
	}
	h, err := s.hasher.Hash(ctx, next)
	if err != nil {
		return err
	}
	if _, err := s.store.UpdateUser(ctx, u.ID, func(x *User) error {
		x.PasswordHash, x.MustChangePassword = h, false
		return nil
	}); err != nil {
		return err
	}
	keep := ""
	if id.Session != nil {
		keep = id.Session.ID
		_ = s.store.SetSessionFresh(ctx, keep, s.now())
	}
	if _, err := s.store.DeleteUserSessions(ctx, u.ID, keep); err != nil {
		return err
	}
	s.limiter.Success(u.Username)
	s.audit(ctx, "auth.password_changed", "notice", "user "+u.Username+" changed their password", map[string]any{"username": u.Username})
	return nil
}

// ReverifyPassword refreshes the session's "fresh" timestamp.
func (s *Service) ReverifyPassword(ctx context.Context, id *Identity, password string) error {
	if id.Session == nil {
		return contracts.Errf(contracts.ErrConflict, "re-verification applies to web sessions only")
	}
	if locked, wait := s.limiter.Locked(id.User.Username, s.now()); locked {
		return retryErr("too many failed attempts; retry later", wait)
	}
	ok, _, err := s.hasher.Verify(ctx, id.User.PasswordHash, password)
	if err != nil {
		return err
	}
	if !ok {
		s.loginFailed(ctx, id.User.Username, "bad_reverify_password", "")
		return &contracts.Error{Code: contracts.ErrUnauthenticated, Message: "password is incorrect", Details: map[string]any{"field": "password"}}
	}
	s.limiter.Success(id.User.Username)
	return s.store.SetSessionFresh(ctx, id.Session.ID, s.now())
}

// fresh reports whether the session was created or re-verified recently.
func (s *Service) fresh(id *Identity) bool {
	return id.Session != nil && s.now().Sub(id.Session.FreshAt) <= freshWindow
}

var errNotFresh = &contracts.Error{Code: contracts.ErrForbidden, Message: "re-enter your password or use a passkey to confirm this action",
	Details: map[string]any{"reason": "fresh_session_required"}}

// ---- self-service ----

// Me is the caller's account view (ADR-028 §9).
type Me struct {
	ID                        string     `json:"id"`
	Username                  string     `json:"username"`
	DisplayName               string     `json:"display_name"`
	Role                      string     `json:"role"`
	Provider                  string     `json:"provider"`
	AuthMethod                string     `json:"auth_method"`
	MustChangePassword        bool       `json:"must_change_password"`
	PasskeyEnrollmentRequired bool       `json:"passkey_enrollment_required"`
	HasPassword               bool       `json:"has_password"`
	PasskeyCount              int        `json:"passkey_count"`
	CreatedAt                 time.Time  `json:"created_at"`
	LastLoginAt               *time.Time `json:"last_login_at"`
}

func tptr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// Me returns the caller's view.
func (s *Service) Me(ctx context.Context, id *Identity) (Me, error) {
	n, err := s.store.CountPasskeys(ctx, id.User.ID)
	if err != nil {
		return Me{}, err
	}
	m := Me{ID: id.User.ID, Username: id.User.Username, DisplayName: id.User.DisplayName, Role: string(id.Role),
		Provider: id.User.Provider, AuthMethod: string(id.Method), MustChangePassword: id.User.MustChangePassword,
		HasPassword: id.User.PasswordHash != "", PasskeyCount: n, CreatedAt: id.User.CreatedAt, LastLoginAt: tptr(id.User.LastLoginAt)}
	if id.Session != nil {
		m.PasskeyEnrollmentRequired = id.Session.EnrollmentRequired
	}
	return m, nil
}

// DisabledMe is reported by GET /auth/me while authentication is disabled.
func DisabledMe() Me {
	return Me{Username: "anonymous", DisplayName: "Authentication disabled", Role: string(contracts.RoleAdmin),
		Provider: "none", AuthMethod: "disabled"}
}

// TokenItem is an API token view.
type TokenItem struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Role       string     `json:"role"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	Token      string     `json:"token,omitempty"` // only at creation
}

func tokenItem(t Token) TokenItem {
	return TokenItem{ID: t.ID, Name: t.Name, Role: string(t.Role), CreatedAt: t.CreatedAt, ExpiresAt: tptr(t.ExpiresAt), LastUsedAt: tptr(t.LastUsedAt)}
}

// ListTokens returns the caller's tokens.
func (s *Service) ListTokens(ctx context.Context, userID string) ([]TokenItem, error) {
	ts, err := s.store.ListTokens(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]TokenItem, 0, len(ts))
	for _, t := range ts {
		out = append(out, tokenItem(t))
	}
	return out, nil
}

func checkName(field, name string, maxLen int) (string, error) {
	n := strings.TrimSpace(name)
	if n == "" || len([]rune(n)) > maxLen {
		return "", &contracts.Error{Code: contracts.ErrInvalid, Message: field + " must be 1-" + itoa(maxLen) + " characters",
			Details: map[string]any{"field": field}}
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f {
			return "", &contracts.Error{Code: contracts.ErrInvalid, Message: field + " must not contain control characters",
				Details: map[string]any{"field": field}}
		}
	}
	return n, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// CreateToken mints a token for the caller. role "" means the caller's
// role; it may not exceed it.
func (s *Service) CreateToken(ctx context.Context, id *Identity, name string, role contracts.Role, expiresInDays int) (TokenItem, error) {
	n, err := checkName("name", name, 64)
	if err != nil {
		return TokenItem{}, err
	}
	if role == "" {
		role = id.Role
	}
	if role.Rank() == 0 {
		return TokenItem{}, &contracts.Error{Code: contracts.ErrInvalid, Message: "role must be viewer, operator or admin", Details: map[string]any{"field": "role"}}
	}
	if !id.Role.AtLeast(role) {
		return TokenItem{}, &contracts.Error{Code: contracts.ErrInvalid, Message: "a token's role cannot exceed your own role",
			Details: map[string]any{"field": "role"}}
	}
	if expiresInDays < 0 || expiresInDays > 3650 {
		return TokenItem{}, &contracts.Error{Code: contracts.ErrInvalid, Message: "expires_in_days must be 1-3650",
			Details: map[string]any{"field": "expires_in_days"}}
	}
	tid, full, h := newAPIToken()
	now := s.now()
	t := Token{ID: tid, UserID: id.User.ID, Name: n, Role: role, SecretHash: h, CreatedAt: now}
	if expiresInDays > 0 {
		t.ExpiresAt = now.Add(time.Duration(expiresInDays) * 24 * time.Hour)
	}
	if err := s.store.CreateToken(ctx, &t); err != nil {
		return TokenItem{}, err
	}
	s.audit(ctx, "auth.token_created", "notice", "API token "+n+" created for "+id.User.Username,
		map[string]any{"username": id.User.Username, "token_id": tid, "name": n, "role": string(role)})
	it := tokenItem(t)
	it.Token = full
	return it, nil
}

// RevokeToken deletes one of the caller's tokens.
func (s *Service) RevokeToken(ctx context.Context, id *Identity, tokenID string) error {
	if err := s.store.DeleteToken(ctx, id.User.ID, tokenID); err != nil {
		return err
	}
	s.audit(ctx, "auth.token_revoked", "notice", "API token revoked for "+id.User.Username,
		map[string]any{"username": id.User.Username, "token_id": tokenID})
	return nil
}

// SessionItem is a web session view.
type SessionItem struct {
	ID         string    `json:"id"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	Remote     string    `json:"remote"`
	UserAgent  string    `json:"user_agent"`
	AuthMethod string    `json:"auth_method"`
	Current    bool      `json:"current"`
}

// ListSessions returns the caller's sessions.
func (s *Service) ListSessions(ctx context.Context, id *Identity) ([]SessionItem, error) {
	ss, err := s.store.ListSessions(ctx, id.User.ID)
	if err != nil {
		return nil, err
	}
	out := make([]SessionItem, 0, len(ss))
	for _, se := range ss {
		out = append(out, SessionItem{ID: se.ID, CreatedAt: se.CreatedAt, LastSeenAt: se.LastSeenAt, Remote: se.Remote,
			UserAgent: se.UserAgent, AuthMethod: string(se.AuthMethod), Current: id.Session != nil && id.Session.ID == se.ID})
	}
	return out, nil
}

// RevokeSession deletes one of the caller's sessions.
func (s *Service) RevokeSession(ctx context.Context, id *Identity, sessionID string) error {
	return s.store.DeleteSession(ctx, id.User.ID, sessionID)
}
