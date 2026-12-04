package auth

import (
	"encoding/json"
	"net/http"

	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Register mounts the /api/v1/auth routes (ADR-028 §9); *Service
// implements restx.Routes. Access control is done by the middleware's
// route policy; handlers only need the attached identity.
func (s *Service) Register(m *http.ServeMux) {
	h := m.HandleFunc
	h("GET /api/v1/auth/providers", s.hProviders)
	h("POST /api/v1/auth/login", s.hLogin)
	h("POST /api/v1/auth/login/passkey/begin", s.hPasskeyLoginBegin)
	h("POST /api/v1/auth/login/passkey/finish", s.hPasskeyLoginFinish)
	h("POST /api/v1/auth/logout", s.hLogout)

	h("GET /api/v1/auth/me", s.hMe)
	h("POST /api/v1/auth/me/password", s.hChangePassword)
	h("POST /api/v1/auth/me/reverify", s.hReverify)
	h("POST /api/v1/auth/me/passkeys/reverify/begin", s.hReverifyBegin)
	h("POST /api/v1/auth/me/passkeys/reverify/finish", s.hReverifyFinish)
	h("GET /api/v1/auth/me/passkeys", s.hMyPasskeys)
	h("POST /api/v1/auth/me/passkeys/begin", s.hPasskeyBegin)
	h("POST /api/v1/auth/me/passkeys/finish", s.hPasskeyFinish)
	h("PATCH /api/v1/auth/me/passkeys/{id}", s.hRenamePasskey)
	h("DELETE /api/v1/auth/me/passkeys/{id}", s.hDeletePasskey)
	h("GET /api/v1/auth/me/tokens", s.hMyTokens)
	h("POST /api/v1/auth/me/tokens", s.hCreateToken)
	h("DELETE /api/v1/auth/me/tokens/{id}", s.hRevokeToken)
	h("GET /api/v1/auth/me/sessions", s.hMySessions)
	h("DELETE /api/v1/auth/me/sessions/{id}", s.hRevokeSession)

	h("GET /api/v1/auth/users", s.hUsers)
	h("POST /api/v1/auth/users", s.hCreateUser)
	h("GET /api/v1/auth/users/{id}", s.hUser)
	h("PATCH /api/v1/auth/users/{id}", s.hPatchUser)
	h("DELETE /api/v1/auth/users/{id}", s.hDeleteUser)
	h("POST /api/v1/auth/users/{id}/password", s.hResetPassword)
	h("GET /api/v1/auth/users/{id}/passkeys", s.hUserPasskeys)
	h("DELETE /api/v1/auth/users/{id}/passkeys/{pid}", s.hDeleteUserPasskey)

	h("GET /api/v1/auth/settings", s.hSettings)
	h("PUT /api/v1/auth/settings", s.hPutSettings)
}

var errAuthDisabled = &contracts.Error{Code: contracts.ErrConflict, Message: "authentication is disabled (app.auth.disabled)",
	Details: map[string]any{"reason": "auth_disabled"}}

// ident returns the caller identity or writes 401 (409 when auth is off).
func (s *Service) ident(w http.ResponseWriter, r *http.Request) (*Identity, bool) {
	if id, ok := IdentityFrom(r.Context()); ok {
		return id, true
	}
	if s.disabled {
		restx.WriteError(w, errAuthDisabled)
	} else {
		restx.WriteError(w, errUnauth)
	}
	return nil, false
}

func meta(r *http.Request) SessionMeta {
	return SessionMeta{Remote: remoteIP(r), UserAgent: r.UserAgent()}
}

type providerView struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	DisplayName string `json:"display_name"`
	Type        string `json:"type"`
}

type passkeyAvail struct {
	Available bool   `json:"available"`
	RPID      string `json:"rp_id"`
	Reason    string `json:"reason,omitempty"`
}

func (s *Service) hProviders(w http.ResponseWriter, r *http.Request) {
	ok, rp, reason := s.PasskeysAvailable(r.Context())
	body := map[string]any{
		"providers": []providerView{{ID: s.local.ID(), Kind: s.local.Kind(), DisplayName: s.local.DisplayName(), Type: "password"}},
		"passkeys":  passkeyAvail{Available: ok, RPID: rp, Reason: reason},
	}
	if s.disabled {
		body["auth_disabled"] = true
	}
	restx.WriteJSON(w, http.StatusOK, body)
}

func (s *Service) okLogin(w http.ResponseWriter, r *http.Request, res *LoginResult) {
	if res.Status != "ok" {
		restx.WriteJSON(w, http.StatusOK, map[string]any{"status": res.Status, "ceremony_id": res.CeremonyID, "options": res.Options})
		return
	}
	SetCookie(w, res.Cookie)
	id := &Identity{User: res.User, Session: res.Session, Role: res.User.Role, Method: res.Session.AuthMethod}
	me, err := s.Me(r.Context(), id)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, map[string]any{"status": "ok", "user": me})
}

func (s *Service) hLogin(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Provider string `json:"provider"`
	}
	if !restx.Decode(w, r, &b, false) {
		return
	}
	res, err := s.Login(r.Context(), b.Provider, b.Username, b.Password, meta(r))
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	s.okLogin(w, r, res)
}

type ceremonyStart struct {
	CeremonyID string `json:"ceremony_id"`
	Options    any    `json:"options"`
}

type ceremonyFinish struct {
	CeremonyID string          `json:"ceremony_id"`
	Credential json.RawMessage `json:"credential"`
}

func decodeFinish(w http.ResponseWriter, r *http.Request) (ceremonyFinish, bool) {
	var b ceremonyFinish
	if !restx.Decode(w, r, &b, false) {
		return b, false
	}
	if b.CeremonyID == "" || len(b.Credential) == 0 {
		restx.WriteError(w, restx.Invalid("ceremony_id and credential are required"))
		return b, false
	}
	return b, true
}

func (s *Service) hPasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	var b struct{}
	if !restx.Decode(w, r, &b, true) {
		return
	}
	id, opts, err := s.BeginPasskeyLogin(r.Context())
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, ceremonyStart{id, opts})
}

func (s *Service) hPasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	b, ok := decodeFinish(w, r)
	if !ok {
		return
	}
	res, err := s.FinishPasskeyLogin(r.Context(), b.CeremonyID, b.Credential, meta(r))
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	s.okLogin(w, r, res)
}

func (s *Service) hLogout(w http.ResponseWriter, r *http.Request) {
	if id, ok := IdentityFrom(r.Context()); ok {
		if err := s.Logout(r.Context(), id); err != nil {
			restx.WriteError(w, err)
			return
		}
	}
	ClearCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) hMe(w http.ResponseWriter, r *http.Request) {
	if s.disabled {
		if _, ok := IdentityFrom(r.Context()); !ok {
			restx.WriteJSON(w, http.StatusOK, DisabledMe())
			return
		}
	}
	id, ok := s.ident(w, r)
	if !ok {
		return
	}
	me, err := s.Me(r.Context(), id)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, me)
}

func (s *Service) hChangePassword(w http.ResponseWriter, r *http.Request) {
	id, ok := s.ident(w, r)
	if !ok {
		return
	}
	var b struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if !restx.Decode(w, r, &b, false) {
		return
	}
	if err := s.ChangePassword(r.Context(), id, b.Current, b.New); err != nil {
		restx.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) hReverify(w http.ResponseWriter, r *http.Request) {
	id, ok := s.ident(w, r)
	if !ok {
		return
	}
	var b struct {
		Password string `json:"password"`
	}
	if !restx.Decode(w, r, &b, false) {
		return
	}
	if err := s.ReverifyPassword(r.Context(), id, b.Password); err != nil {
		restx.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) hReverifyBegin(w http.ResponseWriter, r *http.Request) {
	id, ok := s.ident(w, r)
	if !ok {
		return
	}
	var b struct{}
	if !restx.Decode(w, r, &b, true) {
		return
	}
	cid, opts, err := s.BeginReverify(r.Context(), id)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, ceremonyStart{cid, opts})
}

func (s *Service) hReverifyFinish(w http.ResponseWriter, r *http.Request) {
	id, ok := s.ident(w, r)
	if !ok {
		return
	}
	b, ok := decodeFinish(w, r)
	if !ok {
		return
	}
	if err := s.FinishReverify(r.Context(), id, b.CeremonyID, b.Credential); err != nil {
		restx.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) hMyPasskeys(w http.ResponseWriter, r *http.Request) {
	id, ok := s.ident(w, r)
	if !ok {
		return
	}
	items, err := s.ListPasskeys(r.Context(), id.User.ID)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) hPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	id, ok := s.ident(w, r)
	if !ok {
		return
	}
	var b struct {
		Name string `json:"name"`
	}
	if !restx.Decode(w, r, &b, false) {
		return
	}
	cid, opts, err := s.BeginRegistration(r.Context(), id, b.Name)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, ceremonyStart{cid, opts})
}

func (s *Service) hPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	id, ok := s.ident(w, r)
	if !ok {
		return
	}
	b, ok := decodeFinish(w, r)
	if !ok {
		return
	}
	it, err := s.FinishRegistration(r.Context(), id, b.CeremonyID, b.Credential)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusCreated, it)
}

func (s *Service) hRenamePasskey(w http.ResponseWriter, r *http.Request) {
	id, ok := s.ident(w, r)
	if !ok {
		return
	}
	var b struct {
		Name string `json:"name"`
	}
	if !restx.Decode(w, r, &b, false) {
		return
	}
	it, err := s.RenamePasskey(r.Context(), id.User.ID, r.PathValue("id"), b.Name)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, it)
}

func (s *Service) hDeletePasskey(w http.ResponseWriter, r *http.Request) {
	id, ok := s.ident(w, r)
	if !ok {
		return
	}
	if err := s.DeleteOwnPasskey(r.Context(), id, r.PathValue("id")); err != nil {
		restx.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) hMyTokens(w http.ResponseWriter, r *http.Request) {
	id, ok := s.ident(w, r)
	if !ok {
		return
	}
	items, err := s.ListTokens(r.Context(), id.User.ID)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) hCreateToken(w http.ResponseWriter, r *http.Request) {
	id, ok := s.ident(w, r)
	if !ok {
		return
	}
	var b struct {
		Name          string         `json:"name"`
		Role          contracts.Role `json:"role"`
		ExpiresInDays int            `json:"expires_in_days"`
	}
	if !restx.Decode(w, r, &b, false) {
		return
	}
	it, err := s.CreateToken(r.Context(), id, b.Name, b.Role, b.ExpiresInDays)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusCreated, it)
}

func (s *Service) hRevokeToken(w http.ResponseWriter, r *http.Request) {
	id, ok := s.ident(w, r)
	if !ok {
		return
	}
	if err := s.RevokeToken(r.Context(), id, r.PathValue("id")); err != nil {
		restx.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) hMySessions(w http.ResponseWriter, r *http.Request) {
	id, ok := s.ident(w, r)
	if !ok {
		return
	}
	items, err := s.ListSessions(r.Context(), id)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) hRevokeSession(w http.ResponseWriter, r *http.Request) {
	id, ok := s.ident(w, r)
	if !ok {
		return
	}
	if err := s.RevokeSession(r.Context(), id, r.PathValue("id")); err != nil {
		restx.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- admin ----

func (s *Service) hUsers(w http.ResponseWriter, r *http.Request) {
	items, err := s.ListUsers(r.Context())
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) writeUser(w http.ResponseWriter, r *http.Request, status int, u User) {
	v, err := s.View(r.Context(), u)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, status, v)
}

func (s *Service) hCreateUser(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Username    string         `json:"username"`
		DisplayName string         `json:"display_name"`
		Role        contracts.Role `json:"role"`
		Password    string         `json:"password"`
	}
	if !restx.Decode(w, r, &b, false) {
		return
	}
	u, pw, err := s.CreateUser(r.Context(), b.Username, b.DisplayName, b.Role, b.Password)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	v, err := s.View(r.Context(), u)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	out := map[string]any{"user": v}
	if pw != "" {
		out["initial_password"] = pw
	}
	restx.WriteJSON(w, http.StatusCreated, out)
}

func (s *Service) hUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.store.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	s.writeUser(w, r, http.StatusOK, u)
}

func (s *Service) hPatchUser(w http.ResponseWriter, r *http.Request) {
	var b struct {
		DisplayName *string         `json:"display_name"`
		Role        *contracts.Role `json:"role"`
		Disabled    *bool           `json:"disabled"`
	}
	if !restx.Decode(w, r, &b, false) {
		return
	}
	u, err := s.UpdateUser(r.Context(), r.PathValue("id"), UserPatch{DisplayName: b.DisplayName, Role: b.Role, Disabled: b.Disabled})
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	s.writeUser(w, r, http.StatusOK, u)
}

func (s *Service) hDeleteUser(w http.ResponseWriter, r *http.Request) {
	if err := s.DeleteUser(r.Context(), r.PathValue("id")); err != nil {
		restx.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) hResetPassword(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Password string `json:"password"`
	}
	if !restx.Decode(w, r, &b, true) {
		return
	}
	pw, err := s.ResetPassword(r.Context(), r.PathValue("id"), b.Password, true)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	out := map[string]any{}
	if pw != "" {
		out["initial_password"] = pw
	}
	restx.WriteJSON(w, http.StatusOK, out)
}

func (s *Service) hUserPasskeys(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.store.GetUser(r.Context(), id); err != nil {
		restx.WriteError(w, err)
		return
	}
	items, err := s.ListPasskeys(r.Context(), id)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) hDeleteUserPasskey(w http.ResponseWriter, r *http.Request) {
	if err := s.DeleteUserPasskey(r.Context(), r.PathValue("id"), r.PathValue("pid")); err != nil {
		restx.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) hSettings(w http.ResponseWriter, r *http.Request) {
	restx.WriteJSON(w, http.StatusOK, s.Settings(r.Context()))
}

func (s *Service) hPutSettings(w http.ResponseWriter, r *http.Request) {
	var b struct {
		WebAuthn          WebAuthnSettings `json:"webauthn"`
		Policy            Policy           `json:"policy"`
		Session           json.RawMessage  `json:"session"` // read-only, ignored
		ConfirmInvalidate bool             `json:"confirm_invalidate"`
	}
	if !restx.Decode(w, r, &b, false) {
		return
	}
	v, err := s.UpdateSettings(r.Context(), b.WebAuthn, b.Policy, b.ConfirmInvalidate)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, v)
}
