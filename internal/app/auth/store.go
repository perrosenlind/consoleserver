package auth

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// Bounds (ADR-028). Every table fed by external input is capped.
const (
	MaxUsers           = 1000
	MaxSessionsPerUser = 32
	MaxTokensPerUser   = 50
	MaxPasskeysPerUser = 20
)

// User is one row of the users table.
type User struct {
	ID                 string
	Username           string // lower-case
	DisplayName        string
	Role               contracts.Role
	Provider           string
	ExternalID         string
	PasswordHash       string // "" = no local password
	WebAuthnHandle     []byte // 64 random bytes
	MustChangePassword bool
	Disabled           bool
	CreatedAt          time.Time
	UpdatedAt          time.Time
	LastLoginAt        time.Time
}

// Session is one web session (auth_sessions). Only the token hash is stored.
type Session struct {
	ID                 string
	TokenHash          string
	UserID             string
	AuthMethod         contracts.AuthMethod
	EnrollmentRequired bool
	Remote             string
	UserAgent          string
	CreatedAt          time.Time
	LastSeenAt         time.Time
	FreshAt            time.Time
	ExpiresAt          time.Time // absolute lifetime
}

// Token is one API token (auth_tokens). Only the secret hash is stored.
type Token struct {
	ID         string
	UserID     string
	Name       string
	Role       contracts.Role
	SecretHash string
	CreatedAt  time.Time
	ExpiresAt  time.Time // zero = never
	LastUsedAt time.Time
}

// Passkey is one registered WebAuthn credential (auth_passkeys).
type Passkey struct {
	ID                string
	UserID            string
	CredentialID      []byte
	PublicKey         []byte
	SignCount         uint32
	AAGUID            []byte
	Transports        []string
	UserVerified      bool
	BackupEligible    bool
	BackupState       bool
	AttestationType   string
	AttestationFormat string
	Name              string
	CreatedAt         time.Time
	LastUsedAt        time.Time
}

// Store persists users, sessions, tokens and passkeys in the shared
// database. It keeps no cache: every lookup reads the database, so changes
// made by `csd-app user ...` against a running daemon take effect at once.
type Store struct{ d *db.DB }

// NewStore returns a store over d (migrated).
func NewStore(d *db.DB) *Store { return &Store{d: d} }

// DB returns the underlying database.
func (s *Store) DB() *db.DB { return s.d }

type querier interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

type q struct {
	x querier
	d *db.DB
}

func (c q) exec(ctx context.Context, s string, a ...any) (sql.Result, error) {
	return c.x.ExecContext(ctx, c.d.Rebind(s), a...)
}
func (c q) query(ctx context.Context, s string, a ...any) (*sql.Rows, error) {
	return c.x.QueryContext(ctx, c.d.Rebind(s), a...)
}
func (c q) row(ctx context.Context, s string, a ...any) *sql.Row {
	return c.x.QueryRowContext(ctx, c.d.Rebind(s), a...)
}

func (s *Store) c() q { return q{x: s.d.DB, d: s.d} }

// pgAuthLockKey is the postgres advisory lock serializing auth writes.
const pgAuthLockKey = 0x63736461 // "csda"

// inTx runs fn in one transaction. Writers serialize (sqlite: BEGIN
// IMMEDIATE; postgres: a transaction-scoped advisory lock), so last-admin
// checks cannot race under READ COMMITTED.
func (s *Store) inTx(ctx context.Context, fn func(c q) error) error {
	return s.d.InTx(ctx, func(tx *sql.Tx) error {
		c := q{x: tx, d: s.d}
		if s.d.Dialect() == db.Postgres {
			if _, err := c.exec(ctx, "SELECT pg_advisory_xact_lock(?)", int64(pgAuthLockKey)); err != nil {
				return err
			}
		}
		return fn(c)
	})
}

var b64 = base64.RawURLEncoding

func enc(t time.Time) string { return db.EncodeTime(t) }

func dec(s string) time.Time {
	t, _ := db.DecodeTime(s)
	return t
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func notFound(what string) error {
	return contracts.Errf(contracts.ErrNotFound, what+" not found")
}

func conflict(msg, reason string) error {
	e := contracts.Errf(contracts.ErrConflict, msg)
	if reason != "" {
		e.Details = map[string]any{"reason": reason}
	}
	return e
}

func isUnique(err error) bool {
	if err == nil {
		return false
	}
	m := err.Error()
	return strings.Contains(m, "UNIQUE constraint failed") || strings.Contains(m, "23505") ||
		strings.Contains(m, "duplicate key")
}

// ---- users ----

const userCols = `id, username, display_name, role, provider, external_id, COALESCE(password_hash, ''),
	webauthn_handle, must_change_password, disabled, created_at, updated_at, last_login_at`

type scanner interface{ Scan(dest ...any) error }

func scanUser(r scanner) (User, error) {
	var u User
	var role, handle, ca, ua, la string
	var mc, dis int
	if err := r.Scan(&u.ID, &u.Username, &u.DisplayName, &role, &u.Provider, &u.ExternalID, &u.PasswordHash,
		&handle, &mc, &dis, &ca, &ua, &la); err != nil {
		return User{}, err
	}
	u.Role = contracts.Role(role)
	u.WebAuthnHandle, _ = b64.DecodeString(handle)
	u.MustChangePassword, u.Disabled = mc != 0, dis != 0
	u.CreatedAt, u.UpdatedAt, u.LastLoginAt = dec(ca), dec(ua), dec(la)
	return u, nil
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// CreateUser inserts u. ID, timestamps, ExternalID (local) and the WebAuthn
// handle are filled in when empty.
func (s *Store) CreateUser(ctx context.Context, u *User) error {
	return s.inTx(ctx, func(c q) error { return createUser(ctx, c, u) })
}

func createUser(ctx context.Context, c q, u *User) error {
	var n int
	if err := c.row(ctx, "SELECT COUNT(*) FROM users").Scan(&n); err != nil {
		return err
	}
	if n >= MaxUsers {
		return contracts.Errf(contracts.ErrResourceLimit, "too many users")
	}
	now := contracts.Now()
	if u.ID == "" {
		u.ID = db.NewID()
	}
	if u.Provider == "" {
		u.Provider = ProviderLocal
	}
	if u.ExternalID == "" {
		u.ExternalID = u.ID
	}
	if len(u.WebAuthnHandle) == 0 {
		u.WebAuthnHandle = randomBytes(64)
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	u.UpdatedAt = now
	_, err := c.exec(ctx, `INSERT INTO users (id, username, display_name, role, provider, external_id, password_hash,
		webauthn_handle, must_change_password, disabled, created_at, updated_at, last_login_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Username, u.DisplayName, string(u.Role), u.Provider, u.ExternalID, nullable(u.PasswordHash),
		b64.EncodeToString(u.WebAuthnHandle), b2i(u.MustChangePassword), b2i(u.Disabled), enc(u.CreatedAt), enc(u.UpdatedAt), enc(u.LastLoginAt))
	if isUnique(err) {
		return conflict("a user with this name already exists", "username_taken")
	}
	return err
}

// GetUser returns the user with id.
func (s *Store) GetUser(ctx context.Context, id string) (User, error) {
	return getUser(ctx, s.c(), "id", id)
}

// GetUserByName returns the user with username (case-insensitive).
func (s *Store) GetUserByName(ctx context.Context, username string) (User, error) {
	return getUser(ctx, s.c(), "username", NormalizeUsername(username))
}

// GetUserByHandle returns the user owning a WebAuthn user handle.
func (s *Store) GetUserByHandle(ctx context.Context, handle []byte) (User, error) {
	return getUser(ctx, s.c(), "webauthn_handle", b64.EncodeToString(handle))
}

func getUser(ctx context.Context, c q, col, v string) (User, error) {
	u, err := scanUser(c.row(ctx, "SELECT "+userCols+" FROM users WHERE "+col+" = ?", v))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, notFound("user")
	}
	return u, err
}

// ListUsers returns every user ordered by username (at most MaxUsers).
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.c().query(ctx, "SELECT "+userCols+" FROM users ORDER BY username LIMIT ?", MaxUsers)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func countEnabledAdmins(ctx context.Context, c q) (int, error) {
	var n int
	err := c.row(ctx, "SELECT COUNT(*) FROM users WHERE role = ? AND disabled = 0", string(contracts.RoleAdmin)).Scan(&n)
	return n, err
}

// ErrLastAdmin is returned when a change would leave no enabled admin.
var ErrLastAdmin = &contracts.Error{Code: contracts.ErrConflict,
	Message: "the last enabled admin cannot be demoted, disabled or deleted", Details: map[string]any{"reason": "last_admin"}}

// UpdateUser loads the user, applies fn and saves it in one transaction.
// The change is rejected (ErrLastAdmin) when it leaves no enabled admin.
func (s *Store) UpdateUser(ctx context.Context, id string, fn func(u *User) error) (User, error) {
	var out User
	err := s.inTx(ctx, func(c q) error {
		u, err := getUser(ctx, c, "id", id)
		if err != nil {
			return err
		}
		wasAdmin := u.Role == contracts.RoleAdmin && !u.Disabled
		if err := fn(&u); err != nil {
			return err
		}
		u.UpdatedAt = contracts.Now()
		if _, err := c.exec(ctx, `UPDATE users SET display_name = ?, role = ?, password_hash = ?, must_change_password = ?,
			disabled = ?, updated_at = ?, last_login_at = ? WHERE id = ?`,
			u.DisplayName, string(u.Role), nullable(u.PasswordHash), b2i(u.MustChangePassword), b2i(u.Disabled),
			enc(u.UpdatedAt), enc(u.LastLoginAt), u.ID); err != nil {
			return err
		}
		if wasAdmin && (u.Role != contracts.RoleAdmin || u.Disabled) {
			n, err := countEnabledAdmins(ctx, c)
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrLastAdmin
			}
		}
		out = u
		return nil
	})
	return out, err
}

// DeleteUser removes a user; sessions, tokens and passkeys cascade.
func (s *Store) DeleteUser(ctx context.Context, id string) error {
	return s.inTx(ctx, func(c q) error {
		u, err := getUser(ctx, c, "id", id)
		if err != nil {
			return err
		}
		for _, t := range []string{"auth_sessions", "auth_tokens", "auth_passkeys"} {
			if _, err := c.exec(ctx, "DELETE FROM "+t+" WHERE user_id = ?", id); err != nil {
				return err
			}
		}
		if _, err := c.exec(ctx, "DELETE FROM users WHERE id = ?", id); err != nil {
			return err
		}
		if u.Role == contracts.RoleAdmin && !u.Disabled {
			n, err := countEnabledAdmins(ctx, c)
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrLastAdmin
			}
		}
		return nil
	})
}

// CountEnabledAdmins returns the number of enabled admins.
func (s *Store) CountEnabledAdmins(ctx context.Context) (int, error) {
	return countEnabledAdmins(ctx, s.c())
}

// SetLastLogin records a successful login.
func (s *Store) SetLastLogin(ctx context.Context, id string, t time.Time) error {
	_, err := s.c().exec(ctx, "UPDATE users SET last_login_at = ? WHERE id = ?", enc(t), id)
	return err
}

// ---- sessions ----

const sessionCols = `id, token_hash, user_id, auth_method, passkey_enrollment_required, remote, user_agent,
	created_at, last_seen_at, fresh_at, expires_at`

func scanSession(r scanner) (Session, error) {
	var se Session
	var m, ca, ls, fa, ea string
	var er int
	if err := r.Scan(&se.ID, &se.TokenHash, &se.UserID, &m, &er, &se.Remote, &se.UserAgent, &ca, &ls, &fa, &ea); err != nil {
		return Session{}, err
	}
	se.AuthMethod = contracts.AuthMethod(m)
	se.EnrollmentRequired = er != 0
	se.CreatedAt, se.LastSeenAt, se.FreshAt, se.ExpiresAt = dec(ca), dec(ls), dec(fa), dec(ea)
	return se, nil
}

// CreateSession inserts se and evicts the user's oldest sessions beyond
// MaxSessionsPerUser.
func (s *Store) CreateSession(ctx context.Context, se *Session) error {
	if se.ID == "" {
		se.ID = db.NewID()
	}
	return s.inTx(ctx, func(c q) error {
		if _, err := c.exec(ctx, `INSERT INTO auth_sessions (`+sessionCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			se.ID, se.TokenHash, se.UserID, string(se.AuthMethod), b2i(se.EnrollmentRequired), se.Remote, se.UserAgent,
			enc(se.CreatedAt), enc(se.LastSeenAt), enc(se.FreshAt), enc(se.ExpiresAt)); err != nil {
			return err
		}
		rows, err := c.query(ctx, "SELECT id FROM auth_sessions WHERE user_id = ? ORDER BY created_at DESC, id DESC", se.UserID)
		if err != nil {
			return err
		}
		var evict []string
		i := 0
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			if i >= MaxSessionsPerUser {
				evict = append(evict, id)
			}
			i++
		}
		rows.Close()
		for _, id := range evict {
			if _, err := c.exec(ctx, "DELETE FROM auth_sessions WHERE id = ?", id); err != nil {
				return err
			}
		}
		return nil
	})
}

// SessionByHash returns the session with token hash h and its user.
func (s *Store) SessionByHash(ctx context.Context, h string) (Session, User, error) {
	const cols = `s.id, s.token_hash, s.user_id, s.auth_method, s.passkey_enrollment_required, s.remote, s.user_agent,
		s.created_at, s.last_seen_at, s.fresh_at, s.expires_at,
		u.id, u.username, u.display_name, u.role, u.provider, u.external_id, COALESCE(u.password_hash, ''),
		u.webauthn_handle, u.must_change_password, u.disabled, u.created_at, u.updated_at, u.last_login_at`
	row := s.c().row(ctx, "SELECT "+cols+" FROM auth_sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?", h)
	var se Session
	var m, ca, ls, fa, ea string
	var er int
	var u User
	var role, handle, uca, uua, ula string
	var mc, dis int
	err := row.Scan(&se.ID, &se.TokenHash, &se.UserID, &m, &er, &se.Remote, &se.UserAgent, &ca, &ls, &fa, &ea,
		&u.ID, &u.Username, &u.DisplayName, &role, &u.Provider, &u.ExternalID, &u.PasswordHash, &handle, &mc, &dis, &uca, &uua, &ula)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, User{}, notFound("session")
	}
	if err != nil {
		return Session{}, User{}, err
	}
	se.AuthMethod, se.EnrollmentRequired = contracts.AuthMethod(m), er != 0
	se.CreatedAt, se.LastSeenAt, se.FreshAt, se.ExpiresAt = dec(ca), dec(ls), dec(fa), dec(ea)
	u.Role = contracts.Role(role)
	u.WebAuthnHandle, _ = b64.DecodeString(handle)
	u.MustChangePassword, u.Disabled = mc != 0, dis != 0
	u.CreatedAt, u.UpdatedAt, u.LastLoginAt = dec(uca), dec(uua), dec(ula)
	return se, u, nil
}

// TouchSession records activity.
func (s *Store) TouchSession(ctx context.Context, id string, t time.Time) error {
	_, err := s.c().exec(ctx, "UPDATE auth_sessions SET last_seen_at = ? WHERE id = ?", enc(t), id)
	return err
}

// SetSessionFresh marks a session re-verified at t.
func (s *Store) SetSessionFresh(ctx context.Context, id string, t time.Time) error {
	_, err := s.c().exec(ctx, "UPDATE auth_sessions SET fresh_at = ? WHERE id = ?", enc(t), id)
	return err
}

// ClearEnrollment clears passkey_enrollment_required on every session of a user.
func (s *Store) ClearEnrollment(ctx context.Context, userID string) error {
	_, err := s.c().exec(ctx, "UPDATE auth_sessions SET passkey_enrollment_required = 0 WHERE user_id = ?", userID)
	return err
}

// DeleteSession removes one session (of userID when userID is not empty).
func (s *Store) DeleteSession(ctx context.Context, userID, id string) error {
	qs, args := "DELETE FROM auth_sessions WHERE id = ?", []any{id}
	if userID != "" {
		qs += " AND user_id = ?"
		args = append(args, userID)
	}
	res, err := s.c().exec(ctx, qs, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return notFound("session")
	}
	return nil
}

// DeleteUserSessions removes every session of a user except keepID.
func (s *Store) DeleteUserSessions(ctx context.Context, userID, keepID string) (int64, error) {
	res, err := s.c().exec(ctx, "DELETE FROM auth_sessions WHERE user_id = ? AND id <> ?", userID, keepID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// ListSessions returns a user's sessions, newest first.
func (s *Store) ListSessions(ctx context.Context, userID string) ([]Session, error) {
	rows, err := s.c().query(ctx, "SELECT "+sessionCols+" FROM auth_sessions WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT ?",
		userID, MaxSessionsPerUser)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Session{}
	for rows.Next() {
		se, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, se)
	}
	return out, rows.Err()
}

// PruneSessions deletes sessions past their absolute lifetime or idle
// since before idleBefore.
func (s *Store) PruneSessions(ctx context.Context, now, idleBefore time.Time) (int64, error) {
	res, err := s.c().exec(ctx, "DELETE FROM auth_sessions WHERE expires_at <= ? OR last_seen_at < ?", enc(now), enc(idleBefore))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// ---- tokens ----

const tokenCols = `id, user_id, name, role, secret_hash, created_at, expires_at, last_used_at`

func scanToken(r scanner) (Token, error) {
	var t Token
	var role, ca, ea, lu string
	if err := r.Scan(&t.ID, &t.UserID, &t.Name, &role, &t.SecretHash, &ca, &ea, &lu); err != nil {
		return Token{}, err
	}
	t.Role = contracts.Role(role)
	t.CreatedAt, t.ExpiresAt, t.LastUsedAt = dec(ca), dec(ea), dec(lu)
	return t, nil
}

// CreateToken inserts t (at most MaxTokensPerUser per user).
func (s *Store) CreateToken(ctx context.Context, t *Token) error {
	return s.inTx(ctx, func(c q) error {
		var n int
		if err := c.row(ctx, "SELECT COUNT(*) FROM auth_tokens WHERE user_id = ?", t.UserID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxTokensPerUser {
			return contracts.Errf(contracts.ErrResourceLimit, "too many API tokens (max 50); delete one first")
		}
		_, err := c.exec(ctx, `INSERT INTO auth_tokens (`+tokenCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			t.ID, t.UserID, t.Name, string(t.Role), t.SecretHash, enc(t.CreatedAt), enc(t.ExpiresAt), enc(t.LastUsedAt))
		if isUnique(err) {
			return conflict("token id collision; retry", "")
		}
		return err
	})
}

// GetToken returns the token with id.
func (s *Store) GetToken(ctx context.Context, id string) (Token, error) {
	t, err := scanToken(s.c().row(ctx, "SELECT "+tokenCols+" FROM auth_tokens WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, notFound("token")
	}
	return t, err
}

// ListTokens returns a user's tokens, newest first.
func (s *Store) ListTokens(ctx context.Context, userID string) ([]Token, error) {
	rows, err := s.c().query(ctx, "SELECT "+tokenCols+" FROM auth_tokens WHERE user_id = ? ORDER BY created_at DESC, id LIMIT ?", userID, MaxTokensPerUser)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Token{}
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CountTokens returns the number of tokens of a user.
func (s *Store) CountTokens(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.c().row(ctx, "SELECT COUNT(*) FROM auth_tokens WHERE user_id = ?", userID).Scan(&n)
	return n, err
}

// DeleteToken removes a token of userID.
func (s *Store) DeleteToken(ctx context.Context, userID, id string) error {
	res, err := s.c().exec(ctx, "DELETE FROM auth_tokens WHERE id = ? AND user_id = ?", id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return notFound("token")
	}
	return nil
}

// DeleteUserTokens removes every token of a user.
func (s *Store) DeleteUserTokens(ctx context.Context, userID string) error {
	_, err := s.c().exec(ctx, "DELETE FROM auth_tokens WHERE user_id = ?", userID)
	return err
}

// TouchToken records use.
func (s *Store) TouchToken(ctx context.Context, id string, t time.Time) error {
	_, err := s.c().exec(ctx, "UPDATE auth_tokens SET last_used_at = ? WHERE id = ?", enc(t), id)
	return err
}

// ---- passkeys ----

const passkeyCols = `id, user_id, credential_id, public_key, sign_count, aaguid, transports, user_verified,
	backup_eligible, backup_state, attestation_type, attestation_fmt, name, created_at, last_used_at`

func scanPasskey(r scanner) (Passkey, error) {
	var p Passkey
	var cid, pk, aa, tr, ca, lu string
	var sc int64
	var uv, be, bs int
	if err := r.Scan(&p.ID, &p.UserID, &cid, &pk, &sc, &aa, &tr, &uv, &be, &bs, &p.AttestationType, &p.AttestationFormat,
		&p.Name, &ca, &lu); err != nil {
		return Passkey{}, err
	}
	p.CredentialID, _ = b64.DecodeString(cid)
	p.PublicKey, _ = b64.DecodeString(pk)
	p.AAGUID, _ = b64.DecodeString(aa)
	p.SignCount = uint32(sc)
	_ = json.Unmarshal([]byte(tr), &p.Transports)
	if p.Transports == nil {
		p.Transports = []string{}
	}
	p.UserVerified, p.BackupEligible, p.BackupState = uv != 0, be != 0, bs != 0
	p.CreatedAt, p.LastUsedAt = dec(ca), dec(lu)
	return p, nil
}

// CreatePasskey inserts p (at most MaxPasskeysPerUser per user).
func (s *Store) CreatePasskey(ctx context.Context, p *Passkey) error {
	if p.ID == "" {
		p.ID = db.NewID()
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = contracts.Now()
	}
	tr, _ := json.Marshal(nonNil(p.Transports))
	return s.inTx(ctx, func(c q) error {
		var n int
		if err := c.row(ctx, "SELECT COUNT(*) FROM auth_passkeys WHERE user_id = ?", p.UserID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxPasskeysPerUser {
			return contracts.Errf(contracts.ErrResourceLimit, "too many passkeys (max 20); remove one first")
		}
		_, err := c.exec(ctx, `INSERT INTO auth_passkeys (`+passkeyCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			p.ID, p.UserID, b64.EncodeToString(p.CredentialID), b64.EncodeToString(p.PublicKey), int64(p.SignCount),
			b64.EncodeToString(p.AAGUID), string(tr), b2i(p.UserVerified), b2i(p.BackupEligible), b2i(p.BackupState),
			p.AttestationType, p.AttestationFormat, p.Name, enc(p.CreatedAt), enc(p.LastUsedAt))
		if isUnique(err) {
			return conflict("this passkey is already registered", "passkey_exists")
		}
		return err
	})
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ListPasskeys returns a user's passkeys, oldest first.
func (s *Store) ListPasskeys(ctx context.Context, userID string) ([]Passkey, error) {
	rows, err := s.c().query(ctx, "SELECT "+passkeyCols+" FROM auth_passkeys WHERE user_id = ? ORDER BY created_at, id LIMIT ?", userID, MaxPasskeysPerUser)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Passkey{}
	for rows.Next() {
		p, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// CountPasskeys returns the number of passkeys of a user.
func (s *Store) CountPasskeys(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.c().row(ctx, "SELECT COUNT(*) FROM auth_passkeys WHERE user_id = ?", userID).Scan(&n)
	return n, err
}

// CountAllPasskeys returns the number of registered passkeys.
func (s *Store) CountAllPasskeys(ctx context.Context) (int, error) {
	var n int
	err := s.c().row(ctx, "SELECT COUNT(*) FROM auth_passkeys").Scan(&n)
	return n, err
}

// GetPasskey returns a passkey of userID.
func (s *Store) GetPasskey(ctx context.Context, userID, id string) (Passkey, error) {
	p, err := scanPasskey(s.c().row(ctx, "SELECT "+passkeyCols+" FROM auth_passkeys WHERE id = ? AND user_id = ?", id, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return Passkey{}, notFound("passkey")
	}
	return p, err
}

// RecordPasskeyUse stores the new sign count, backup state and use time.
func (s *Store) RecordPasskeyUse(ctx context.Context, id string, count uint32, backupState bool, t time.Time) error {
	_, err := s.c().exec(ctx, "UPDATE auth_passkeys SET sign_count = ?, backup_state = ?, last_used_at = ? WHERE id = ?",
		int64(count), b2i(backupState), enc(t), id)
	return err
}

// RenamePasskey renames a passkey of userID.
func (s *Store) RenamePasskey(ctx context.Context, userID, id, name string) (Passkey, error) {
	res, err := s.c().exec(ctx, "UPDATE auth_passkeys SET name = ? WHERE id = ? AND user_id = ?", name, id, userID)
	if err != nil {
		return Passkey{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Passkey{}, notFound("passkey")
	}
	return s.GetPasskey(ctx, userID, id)
}

// DeletePasskey removes a passkey of userID.
func (s *Store) DeletePasskey(ctx context.Context, userID, id string) error {
	res, err := s.c().exec(ctx, "DELETE FROM auth_passkeys WHERE id = ? AND user_id = ?", id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return notFound("passkey")
	}
	return nil
}

// DeleteUserPasskeys removes every passkey of a user (userID "" = all users).
func (s *Store) DeleteUserPasskeys(ctx context.Context, userID string) (int64, error) {
	qs, args := "DELETE FROM auth_passkeys", []any{}
	if userID != "" {
		qs += " WHERE user_id = ?"
		args = append(args, userID)
	}
	res, err := s.c().exec(ctx, qs, args...)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
