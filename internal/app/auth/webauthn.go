package auth

import (
	"bytes"
	"container/list"
	"context"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// WebAuthnSettings is stored under settings key auth.webauthn. An empty
// RPID means passkeys are unavailable.
type WebAuthnSettings struct {
	RPID          string   `json:"rp_id"`
	RPDisplayName string   `json:"rp_display_name"`
	Origins       []string `json:"origins"`
}

// WebAuthnSettings returns the stored settings with effective origins.
func (s *Service) WebAuthnSettings(ctx context.Context) WebAuthnSettings {
	var w WebAuthnSettings
	if err := s.settings.Get(ctx, SettingWebAuthn, &w); err != nil && !isNotFound(err) {
		s.log.Warn("webauthn settings", "err", err)
	}
	if w.RPDisplayName == "" {
		w.RPDisplayName = "csd console server"
	}
	if w.Origins == nil {
		w.Origins = []string{}
	}
	if w.RPID != "" && len(w.Origins) == 0 {
		w.Origins = s.defaultOrigins(w.RPID)
	}
	return w
}

func (s *Service) defaultOrigins(rpID string) []string {
	out := []string{"https://" + rpID}
	for _, p := range s.webPorts() {
		if p > 0 && p != 443 {
			o := "https://" + net.JoinHostPort(rpID, strconv.Itoa(p))
			if !slices.Contains(out, o) {
				out = append(out, o)
			}
		}
	}
	return out
}

var errPasskeysNotConfigured = &contracts.Error{Code: contracts.ErrConflict,
	Message: "passkeys are not configured: set a relying party ID (a DNS name of this server reached over trusted HTTPS)",
	Details: map[string]any{"reason": "passkeys_not_configured"}}

// webAuthn builds a relying party from the current settings.
func (s *Service) webAuthn(ctx context.Context) (*webauthn.WebAuthn, error) {
	w := s.WebAuthnSettings(ctx)
	if w.RPID == "" {
		return nil, errPasskeysNotConfigured
	}
	to := webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute, TimeoutUVD: 5 * time.Minute}
	wa, err := webauthn.New(&webauthn.Config{RPID: w.RPID, RPDisplayName: w.RPDisplayName, RPOrigins: w.Origins,
		AttestationPreference: protocol.PreferNoAttestation,
		Timeouts:              webauthn.TimeoutsConfig{Login: to, Registration: to}})
	if err != nil {
		s.log.Warn("webauthn config", "err", err)
		return nil, errPasskeysNotConfigured
	}
	return wa, nil
}

// PasskeysAvailable reports whether passkeys are configured (and why not).
func (s *Service) PasskeysAvailable(ctx context.Context) (bool, string, string) {
	w := s.WebAuthnSettings(ctx)
	if _, err := s.webAuthn(ctx); err != nil {
		return false, w.RPID, "passkeys_not_configured"
	}
	return true, w.RPID, ""
}

// ValidRPID reports whether id is usable as a WebAuthn RP ID: a DNS name
// (never an IP address).
func ValidRPID(id string) bool {
	if id == "" || len(id) > 253 || net.ParseIP(id) != nil || strings.HasPrefix(id, "[") {
		return false
	}
	for _, label := range strings.Split(id, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// validOrigin checks an origin for rpID: https://host[:port] with host
// equal to or a subdomain of rpID (http allowed for localhost only).
func validOrigin(o, rpID string) bool {
	u, err := url.Parse(o)
	if err != nil || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.User != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h != rpID && !strings.HasSuffix(h, "."+rpID) {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && rpID == "localhost"
}

// ---- ceremonies ----

type ceremonyPurpose string

const (
	purposeLogin    ceremonyPurpose = "login"         // passwordless (discoverable)
	purposeSecond   ceremonyPurpose = "second_factor" // after a password
	purposeRegister ceremonyPurpose = "register"
	purposeReverify ceremonyPurpose = "reverify"
)

type ceremony struct {
	id        string
	purpose   ceremonyPurpose
	userID    string
	sessionID string
	name      string // passkey name (register)
	data      webauthn.SessionData
	rpID      string
	expires   time.Time
}

// ceremonies is a bounded, single-use store of WebAuthn ceremony state
// (oldest evicted when full).
type ceremonies struct {
	mu  sync.Mutex
	max int
	ttl time.Duration
	ll  *list.List
	m   map[string]*list.Element
}

func newCeremonies(max int, ttl time.Duration) *ceremonies {
	return &ceremonies{max: max, ttl: ttl, ll: list.New(), m: map[string]*list.Element{}}
}

func (c *ceremonies) put(cr *ceremony, now time.Time) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.ll.Len() >= c.max {
		old := c.ll.Back()
		c.ll.Remove(old)
		delete(c.m, old.Value.(*ceremony).id)
	}
	cr.id = b64.EncodeToString(randomBytes(18))
	cr.expires = now.Add(c.ttl)
	c.m[cr.id] = c.ll.PushFront(cr)
	return cr.id
}

// take removes and returns a live ceremony with one of the purposes.
func (c *ceremonies) take(id string, now time.Time, purposes ...ceremonyPurpose) (*ceremony, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.m[id]
	if !ok {
		return nil, errCeremony
	}
	c.ll.Remove(el)
	delete(c.m, id)
	cr := el.Value.(*ceremony)
	if !now.Before(cr.expires) || !slices.Contains(purposes, cr.purpose) {
		return nil, errCeremony
	}
	return cr, nil
}

func (c *ceremonies) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

var errCeremony = &contracts.Error{Code: contracts.ErrInvalid, Message: "unknown or expired passkey ceremony; start again",
	Details: map[string]any{"field": "ceremony_id", "reason": "ceremony_expired"}}

var errPasskeyFailed = contracts.Errf(contracts.ErrUnauthenticated, "passkey verification failed")

// ---- WebAuthn user adapter ----

type waUser struct {
	u     User
	creds []webauthn.Credential
}

func (w *waUser) WebAuthnID() []byte                         { return w.u.WebAuthnHandle }
func (w *waUser) WebAuthnName() string                       { return w.u.Username }
func (w *waUser) WebAuthnCredentials() []webauthn.Credential { return w.creds }
func (w *waUser) WebAuthnDisplayName() string {
	if w.u.DisplayName != "" {
		return w.u.DisplayName
	}
	return w.u.Username
}

func toCredential(p Passkey) webauthn.Credential {
	tr := make([]protocol.AuthenticatorTransport, 0, len(p.Transports))
	for _, t := range p.Transports {
		tr = append(tr, protocol.AuthenticatorTransport(t))
	}
	return webauthn.Credential{ID: p.CredentialID, PublicKey: p.PublicKey, AttestationType: p.AttestationType,
		AttestationFormat: p.AttestationFormat, Transport: tr,
		Flags:         webauthn.CredentialFlags{UserPresent: true, UserVerified: p.UserVerified, BackupEligible: p.BackupEligible, BackupState: p.BackupState},
		Authenticator: webauthn.Authenticator{AAGUID: p.AAGUID, SignCount: p.SignCount}}
}

func (s *Service) loadWAUser(ctx context.Context, u User) (*waUser, []Passkey, error) {
	pks, err := s.store.ListPasskeys(ctx, u.ID)
	if err != nil {
		return nil, nil, err
	}
	w := &waUser{u: u}
	for _, p := range pks {
		w.creds = append(w.creds, toCredential(p))
	}
	return w, pks, nil
}

func descriptors(pks []Passkey) []protocol.CredentialDescriptor {
	out := make([]protocol.CredentialDescriptor, 0, len(pks))
	for _, p := range pks {
		c := toCredential(p)
		out = append(out, c.Descriptor())
	}
	return out
}

// ---- login ceremonies ----

func (s *Service) beginSecondFactor(ctx context.Context, wa *webauthn.WebAuthn, u User) (string, any, error) {
	w, pks, err := s.loadWAUser(ctx, u)
	if err != nil {
		return "", nil, err
	}
	opts, data, err := wa.BeginLogin(w, webauthn.WithAllowedCredentials(descriptors(pks)),
		webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		return "", nil, err
	}
	id := s.ceremonies.put(&ceremony{purpose: purposeSecond, userID: u.ID, data: *data, rpID: wa.Config.RPID}, s.now())
	return id, opts, nil
}

// BeginPasskeyLogin starts a passwordless (discoverable) login.
func (s *Service) BeginPasskeyLogin(ctx context.Context) (string, any, error) {
	wa, err := s.webAuthn(ctx)
	if err != nil {
		return "", nil, err
	}
	opts, data, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return "", nil, err
	}
	id := s.ceremonies.put(&ceremony{purpose: purposeLogin, data: *data, rpID: wa.Config.RPID}, s.now())
	return id, opts, nil
}

// FinishPasskeyLogin completes a passwordless login or the passkey second
// factor of a password login and starts a session.
func (s *Service) FinishPasskeyLogin(ctx context.Context, ceremonyID string, credential []byte, meta SessionMeta) (*LoginResult, error) {
	if err := s.checkIP(ctx, meta.Remote); err != nil {
		return nil, err
	}
	cr, err := s.ceremonies.take(ceremonyID, s.now(), purposeLogin, purposeSecond)
	if err != nil {
		return nil, err
	}
	u, pk, err := s.verifyAssertion(ctx, cr, credential)
	if err != nil {
		name := ""
		if cr.userID != "" {
			if uu, gerr := s.store.GetUser(ctx, cr.userID); gerr == nil {
				name = uu.Username
			}
		}
		s.audit(ctx, "auth.login_failed", "warning", "passkey login failed",
			map[string]any{"username": name, "reason": "passkey_failed", "remote": meta.Remote})
		if name != "" {
			s.limiter.Fail(name, s.now())
		}
		return nil, err
	}
	_ = pk
	m := contracts.AuthPasskey
	if cr.purpose == purposeSecond {
		m = contracts.AuthPasswordPasskey
	}
	s.limiter.Success(u.Username)
	tok, se, err := s.startSession(ctx, u, m, false, meta)
	if err != nil {
		return nil, err
	}
	return &LoginResult{Status: "ok", User: u, Cookie: tok, Session: se, PasskeyUsed: true}, nil
}

// verifyAssertion validates an assertion for a ceremony, rejects sign
// count regressions and records the use.
func (s *Service) verifyAssertion(ctx context.Context, cr *ceremony, credential []byte) (User, Passkey, error) {
	wa, err := s.webAuthn(ctx)
	if err != nil {
		return User{}, Passkey{}, err
	}
	if wa.Config.RPID != cr.rpID {
		return User{}, Passkey{}, errCeremony
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(credential)
	if err != nil {
		return User{}, Passkey{}, &contracts.Error{Code: contracts.ErrInvalid, Message: "malformed passkey credential", Details: map[string]any{"field": "credential"}}
	}
	var (
		u   User
		pks []Passkey
	)
	if cr.userID != "" {
		if u, err = s.store.GetUser(ctx, cr.userID); err != nil {
			return User{}, Passkey{}, errPasskeyFailed
		}
		w, list, err := s.loadWAUser(ctx, u)
		if err != nil {
			return User{}, Passkey{}, err
		}
		pks = list
		if _, err := wa.ValidateLogin(w, cr.data, parsed); err != nil {
			s.log.Debug("passkey assertion rejected", "err", err)
			return User{}, Passkey{}, errPasskeyFailed
		}
	} else {
		var found *waUser
		handler := func(rawID, userHandle []byte) (webauthn.User, error) {
			uu, err := s.store.GetUserByHandle(ctx, userHandle)
			if err != nil {
				return nil, err
			}
			w, list, err := s.loadWAUser(ctx, uu)
			if err != nil {
				return nil, err
			}
			found, pks = w, list
			return w, nil
		}
		if _, _, err := wa.ValidatePasskeyLogin(handler, cr.data, parsed); err != nil || found == nil {
			s.log.Debug("passkey assertion rejected", "err", err)
			return User{}, Passkey{}, errPasskeyFailed
		}
		u = found.u
	}
	if u.Disabled {
		return User{}, Passkey{}, errPasskeyFailed
	}
	var pk Passkey
	for _, p := range pks {
		if bytes.Equal(p.CredentialID, parsed.RawID) {
			pk = p
		}
	}
	if pk.ID == "" {
		return User{}, Passkey{}, errPasskeyFailed
	}
	got := parsed.Response.AuthenticatorData.Counter
	if (got != 0 || pk.SignCount != 0) && got <= pk.SignCount {
		s.audit(ctx, "auth.passkey_counter_regression", "error",
			"passkey "+pk.Name+" of "+u.Username+" presented a non-increasing signature counter (possible cloned authenticator)",
			map[string]any{"username": u.Username, "passkey_id": pk.ID, "stored": pk.SignCount, "presented": got})
		return User{}, Passkey{}, errPasskeyFailed
	}
	if err := s.store.RecordPasskeyUse(ctx, pk.ID, got, parsed.Response.AuthenticatorData.Flags.HasBackupState(), s.now()); err != nil {
		return User{}, Passkey{}, err
	}
	return u, pk, nil
}

// ---- reverify with a passkey ----

// BeginReverify starts a passkey assertion that re-verifies the session.
func (s *Service) BeginReverify(ctx context.Context, id *Identity) (string, any, error) {
	if id.Session == nil {
		return "", nil, contracts.Errf(contracts.ErrConflict, "re-verification applies to web sessions only")
	}
	wa, err := s.webAuthn(ctx)
	if err != nil {
		return "", nil, err
	}
	w, pks, err := s.loadWAUser(ctx, id.User)
	if err != nil {
		return "", nil, err
	}
	if len(pks) == 0 {
		return "", nil, &contracts.Error{Code: contracts.ErrConflict, Message: "you have no passkeys", Details: map[string]any{"reason": "no_passkeys"}}
	}
	opts, data, err := wa.BeginLogin(w, webauthn.WithAllowedCredentials(descriptors(pks)),
		webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		return "", nil, err
	}
	cid := s.ceremonies.put(&ceremony{purpose: purposeReverify, userID: id.User.ID, sessionID: id.Session.ID, data: *data, rpID: wa.Config.RPID}, s.now())
	return cid, opts, nil
}

// FinishReverify completes a passkey re-verification.
func (s *Service) FinishReverify(ctx context.Context, id *Identity, ceremonyID string, credential []byte) error {
	cr, err := s.ceremonies.take(ceremonyID, s.now(), purposeReverify)
	if err != nil {
		return err
	}
	if id.Session == nil || cr.userID != id.User.ID || cr.sessionID != id.Session.ID {
		return errCeremony
	}
	if _, _, err := s.verifyAssertion(ctx, cr, credential); err != nil {
		return err
	}
	return s.store.SetSessionFresh(ctx, id.Session.ID, s.now())
}

// ---- registration ----

// PasskeyItem is the passkey view (ADR-028 §9).
type PasskeyItem struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at"`
	BackupEligible bool       `json:"backup_eligible"`
	BackupState    bool       `json:"backup_state"`
	Transports     []string   `json:"transports"`
	AAGUID         string     `json:"aaguid"`
}

func passkeyItem(p Passkey) PasskeyItem {
	aa := ""
	if u, err := uuid.FromBytes(p.AAGUID); err == nil {
		aa = u.String()
	}
	return PasskeyItem{ID: p.ID, Name: p.Name, CreatedAt: p.CreatedAt, LastUsedAt: tptr(p.LastUsedAt), BackupEligible: p.BackupEligible,
		BackupState: p.BackupState, Transports: nonNil(p.Transports), AAGUID: aa}
}

// ListPasskeys returns a user's passkeys.
func (s *Service) ListPasskeys(ctx context.Context, userID string) ([]PasskeyItem, error) {
	pks, err := s.store.ListPasskeys(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]PasskeyItem, 0, len(pks))
	for _, p := range pks {
		out = append(out, passkeyItem(p))
	}
	return out, nil
}

// credentialParams restricts algorithms to ES256, EdDSA and RS256.
var credentialParams = []protocol.CredentialParameter{
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgEdDSA},
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgRS256},
}

// BeginRegistration starts registering a passkey for the caller.
func (s *Service) BeginRegistration(ctx context.Context, id *Identity, name string) (string, any, error) {
	n, err := checkName("name", name, 64)
	if err != nil {
		return "", nil, err
	}
	wa, err := s.webAuthn(ctx)
	if err != nil {
		return "", nil, err
	}
	w, pks, err := s.loadWAUser(ctx, id.User)
	if err != nil {
		return "", nil, err
	}
	if len(pks) >= MaxPasskeysPerUser {
		return "", nil, contracts.Errf(contracts.ErrResourceLimit, "too many passkeys (max 20); remove one first")
	}
	opts, data, err := wa.BeginRegistration(w,
		webauthn.WithExclusions(descriptors(pks)),
		webauthn.WithCredentialParameters(credentialParams),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey: protocol.ResidentKeyRequirementPreferred, UserVerification: protocol.VerificationPreferred}),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementPreferred))
	if err != nil {
		return "", nil, err
	}
	sid := ""
	if id.Session != nil {
		sid = id.Session.ID
	}
	cid := s.ceremonies.put(&ceremony{purpose: purposeRegister, userID: id.User.ID, sessionID: sid, name: n, data: *data, rpID: wa.Config.RPID}, s.now())
	return cid, opts, nil
}

// FinishRegistration stores the new passkey. Registering a passkey clears
// a pending passkey-enrollment requirement on the user's sessions.
func (s *Service) FinishRegistration(ctx context.Context, id *Identity, ceremonyID string, credential []byte) (PasskeyItem, error) {
	cr, err := s.ceremonies.take(ceremonyID, s.now(), purposeRegister)
	if err != nil {
		return PasskeyItem{}, err
	}
	if cr.userID != id.User.ID {
		return PasskeyItem{}, errCeremony
	}
	wa, err := s.webAuthn(ctx)
	if err != nil {
		return PasskeyItem{}, err
	}
	if wa.Config.RPID != cr.rpID {
		return PasskeyItem{}, errCeremony
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(credential)
	if err != nil {
		return PasskeyItem{}, &contracts.Error{Code: contracts.ErrInvalid, Message: "malformed passkey credential", Details: map[string]any{"field": "credential"}}
	}
	w, _, err := s.loadWAUser(ctx, id.User)
	if err != nil {
		return PasskeyItem{}, err
	}
	cred, err := wa.CreateCredential(w, cr.data, parsed)
	if err != nil {
		s.log.Debug("passkey registration rejected", "err", err)
		return PasskeyItem{}, &contracts.Error{Code: contracts.ErrInvalid, Message: "passkey registration failed verification",
			Details: map[string]any{"reason": "registration_failed"}}
	}
	tr := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		tr = append(tr, string(t))
	}
	p := Passkey{UserID: id.User.ID, CredentialID: cred.ID, PublicKey: cred.PublicKey, SignCount: cred.Authenticator.SignCount,
		AAGUID: cred.Authenticator.AAGUID, Transports: tr, UserVerified: cred.Flags.UserVerified, BackupEligible: cred.Flags.BackupEligible,
		BackupState: cred.Flags.BackupState, AttestationType: cred.AttestationType, AttestationFormat: cred.AttestationFormat,
		Name: cr.name, CreatedAt: s.now()}
	if err := s.store.CreatePasskey(ctx, &p); err != nil {
		return PasskeyItem{}, err
	}
	if err := s.store.ClearEnrollment(ctx, id.User.ID); err != nil {
		return PasskeyItem{}, err
	}
	s.audit(ctx, "auth.passkey_added", "notice", "passkey "+p.Name+" added for "+id.User.Username,
		map[string]any{"username": id.User.Username, "passkey_id": p.ID, "name": p.Name})
	return passkeyItem(p), nil
}

// RenamePasskey renames one of the caller's passkeys.
func (s *Service) RenamePasskey(ctx context.Context, userID, id, name string) (PasskeyItem, error) {
	n, err := checkName("name", name, 64)
	if err != nil {
		return PasskeyItem{}, err
	}
	p, err := s.store.RenamePasskey(ctx, userID, id, n)
	if err != nil {
		return PasskeyItem{}, err
	}
	return passkeyItem(p), nil
}

// DeleteOwnPasskey removes one of the caller's passkeys; it needs a fresh
// session (ADR-028 §6).
func (s *Service) DeleteOwnPasskey(ctx context.Context, id *Identity, pid string) error {
	if !s.fresh(id) {
		return errNotFresh
	}
	return s.deletePasskey(ctx, id.User, pid)
}

// DeleteUserPasskey removes a passkey of any user (admin).
func (s *Service) DeleteUserPasskey(ctx context.Context, userID, pid string) error {
	u, err := s.store.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	return s.deletePasskey(ctx, u, pid)
}

func (s *Service) deletePasskey(ctx context.Context, u User, pid string) error {
	p, err := s.store.GetPasskey(ctx, u.ID, pid)
	if err != nil {
		return err
	}
	if err := s.store.DeletePasskey(ctx, u.ID, pid); err != nil {
		return err
	}
	s.audit(ctx, "auth.passkey_removed", "notice", "passkey "+p.Name+" removed for "+u.Username,
		map[string]any{"username": u.Username, "passkey_id": pid, "name": p.Name})
	return nil
}

// ---- settings ----

// SettingsView is GET/PUT /auth/settings.
type SettingsView struct {
	WebAuthn WebAuthnSettings `json:"webauthn"`
	Policy   Policy           `json:"policy"`
	Session  SessionTimeouts  `json:"session"`
}

// SessionTimeouts are read-only (config app.auth). Values are Go
// duration strings, e.g. "8h0m0s".
type SessionTimeouts struct {
	IdleTimeout string `json:"idle_timeout"`
	MaxLifetime string `json:"max_lifetime"`
}

// Settings returns the auth settings.
func (s *Service) Settings(ctx context.Context) SettingsView {
	return SettingsView{WebAuthn: s.WebAuthnSettings(ctx), Policy: s.Policy(ctx),
		Session: SessionTimeouts{IdleTimeout: s.idle.String(), MaxLifetime: s.life.String()}}
}

// ErrConfirmInvalidate is returned when changing rp_id without confirmation.
var ErrConfirmInvalidate = &contracts.Error{Code: contracts.ErrConflict,
	Message: "changing the relying party ID invalidates every registered passkey; resend with confirm_invalidate: true",
	Details: map[string]any{"reason": "confirm_invalidate_required"}}

// UpdateSettings validates and stores WebAuthn and policy settings.
// Changing rp_id deletes every registered passkey (they can no longer be
// used) and needs confirmInvalidate when any exist.
func (s *Service) UpdateSettings(ctx context.Context, w WebAuthnSettings, p Policy, confirmInvalidate bool) (SettingsView, error) {
	w.RPID = strings.ToLower(strings.TrimSpace(w.RPID))
	if w.RPID != "" && !ValidRPID(w.RPID) {
		return SettingsView{}, &contracts.Error{Code: contracts.ErrInvalid,
			Message: "rp_id must be a DNS name of this server (an IP address is never valid)", Details: map[string]any{"field": "webauthn.rp_id"}}
	}
	if len([]rune(w.RPDisplayName)) > 64 {
		return SettingsView{}, &contracts.Error{Code: contracts.ErrInvalid, Message: "rp_display_name too long (max 64)", Details: map[string]any{"field": "webauthn.rp_display_name"}}
	}
	var stored WebAuthnSettings
	_ = s.settings.Get(ctx, SettingWebAuthn, &stored)
	// Origins echoed back from GET are the derived defaults (for the old or
	// the new rp_id): keep deriving them instead of pinning them.
	if len(stored.Origins) == 0 && (sameSet(w.Origins, s.defaultOrigins(stored.RPID)) || sameSet(w.Origins, s.defaultOrigins(w.RPID))) {
		w.Origins = nil
	}
	if len(w.Origins) > 16 {
		return SettingsView{}, &contracts.Error{Code: contracts.ErrInvalid, Message: "at most 16 origins", Details: map[string]any{"field": "webauthn.origins"}}
	}
	for _, o := range w.Origins {
		if w.RPID == "" || !validOrigin(o, w.RPID) {
			return SettingsView{}, &contracts.Error{Code: contracts.ErrInvalid,
				Message: "origin " + strconv.Quote(o) + " must be https://<rp_id or a subdomain>[:port]", Details: map[string]any{"field": "webauthn.origins"}}
		}
	}
	switch p.RequirePasskey {
	case "off", "admins", "all":
	case "":
		p.RequirePasskey = "off"
	default:
		return SettingsView{}, &contracts.Error{Code: contracts.ErrInvalid, Message: "require_passkey must be off, admins or all", Details: map[string]any{"field": "policy.require_passkey"}}
	}
	cur := s.WebAuthnSettings(ctx)
	if stored.RPID != w.RPID {
		n, err := s.store.CountAllPasskeys(ctx)
		if err != nil {
			return SettingsView{}, err
		}
		if n > 0 && !confirmInvalidate {
			return SettingsView{}, &contracts.Error{Code: ErrConfirmInvalidate.Code, Message: ErrConfirmInvalidate.Message,
				Details: map[string]any{"reason": "confirm_invalidate_required", "passkey_count": n}}
		}
		if n > 0 {
			if _, err := s.store.DeleteUserPasskeys(ctx, ""); err != nil {
				return SettingsView{}, err
			}
			s.audit(ctx, "auth.passkey_removed", "warning", "relying party ID changed; all registered passkeys were removed",
				map[string]any{"count": n, "old_rp_id": stored.RPID, "new_rp_id": w.RPID})
		}
	}
	if w.Origins == nil {
		w.Origins = []string{}
	}
	if err := s.settings.Set(ctx, SettingWebAuthn, w); err != nil {
		return SettingsView{}, err
	}
	if err := s.settings.Set(ctx, SettingPolicy, p); err != nil {
		return SettingsView{}, err
	}
	s.audit(ctx, "auth.settings_changed", "notice", "authentication settings changed",
		map[string]any{"rp_id": w.RPID, "old_rp_id": cur.RPID, "require_passkey": p.RequirePasskey})
	return s.Settings(ctx), nil
}

func sameSet(a, b []string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}
