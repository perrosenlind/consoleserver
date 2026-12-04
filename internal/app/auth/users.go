package auth

import (
	"context"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// UserView is the admin view of a user (ADR-028 §9: Me minus session
// fields plus disabled and token_count).
type UserView struct {
	ID                 string     `json:"id"`
	Username           string     `json:"username"`
	DisplayName        string     `json:"display_name"`
	Role               string     `json:"role"`
	Provider           string     `json:"provider"`
	MustChangePassword bool       `json:"must_change_password"`
	HasPassword        bool       `json:"has_password"`
	PasskeyCount       int        `json:"passkey_count"`
	CreatedAt          time.Time  `json:"created_at"`
	LastLoginAt        *time.Time `json:"last_login_at"`
	Disabled           bool       `json:"disabled"`
	TokenCount         int        `json:"token_count"`
}

// View builds the admin view of u.
func (s *Service) View(ctx context.Context, u User) (UserView, error) {
	pk, err := s.store.CountPasskeys(ctx, u.ID)
	if err != nil {
		return UserView{}, err
	}
	tk, err := s.store.CountTokens(ctx, u.ID)
	if err != nil {
		return UserView{}, err
	}
	return UserView{ID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Role: string(u.Role), Provider: u.Provider,
		MustChangePassword: u.MustChangePassword, HasPassword: u.PasswordHash != "", PasskeyCount: pk, CreatedAt: u.CreatedAt,
		LastLoginAt: tptr(u.LastLoginAt), Disabled: u.Disabled, TokenCount: tk}, nil
}

// ListUsers returns the admin view of every user.
func (s *Service) ListUsers(ctx context.Context) ([]UserView, error) {
	us, err := s.store.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]UserView, 0, len(us))
	for _, u := range us {
		v, err := s.View(ctx, u)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func checkRole(r contracts.Role) error {
	if r.Rank() == 0 {
		return &contracts.Error{Code: contracts.ErrInvalid, Message: "role must be viewer, operator or admin", Details: map[string]any{"field": "role"}}
	}
	return nil
}

// CreateUser adds a local user. With an empty password a random one is
// generated, returned once, and must be changed at first login.
func (s *Service) CreateUser(ctx context.Context, username, displayName string, role contracts.Role, password string) (User, string, error) {
	name := NormalizeUsername(username)
	if err := CheckUsername(name); err != nil {
		return User{}, "", err
	}
	if err := checkRole(role); err != nil {
		return User{}, "", err
	}
	if len([]rune(displayName)) > 128 {
		return User{}, "", &contracts.Error{Code: contracts.ErrInvalid, Message: "display_name too long (max 128)", Details: map[string]any{"field": "display_name"}}
	}
	generated := ""
	mustChange := false
	if password == "" {
		generated = GeneratePassword(bootstrapPwdLen)
		password, mustChange = generated, true
	} else if err := CheckPassword(name, password); err != nil {
		return User{}, "", err
	}
	h, err := s.hasher.Hash(ctx, password)
	if err != nil {
		return User{}, "", err
	}
	u := User{Username: name, DisplayName: displayName, Role: role, Provider: ProviderLocal, PasswordHash: h, MustChangePassword: mustChange}
	if err := s.store.CreateUser(ctx, &u); err != nil {
		return User{}, "", err
	}
	s.audit(ctx, "auth.user_created", "notice", "user "+name+" created", map[string]any{"username": name, "user_id": u.ID, "role": string(role)})
	return u, generated, nil
}

// UserPatch is a partial admin update.
type UserPatch struct {
	DisplayName *string
	Role        *contracts.Role
	Disabled    *bool
}

// UpdateUser applies a patch. Disabling revokes the user's sessions and
// tokens; the last enabled admin is protected.
func (s *Service) UpdateUser(ctx context.Context, id string, p UserPatch) (User, error) {
	if p.Role != nil {
		if err := checkRole(*p.Role); err != nil {
			return User{}, err
		}
	}
	if p.DisplayName != nil && len([]rune(*p.DisplayName)) > 128 {
		return User{}, &contracts.Error{Code: contracts.ErrInvalid, Message: "display_name too long (max 128)", Details: map[string]any{"field": "display_name"}}
	}
	changes := map[string]any{}
	u, err := s.store.UpdateUser(ctx, id, func(u *User) error {
		if p.DisplayName != nil && *p.DisplayName != u.DisplayName {
			u.DisplayName = *p.DisplayName
			changes["display_name"] = u.DisplayName
		}
		if p.Role != nil && *p.Role != u.Role {
			u.Role = *p.Role
			changes["role"] = string(u.Role)
		}
		if p.Disabled != nil && *p.Disabled != u.Disabled {
			u.Disabled = *p.Disabled
			changes["disabled"] = u.Disabled
		}
		return nil
	})
	if err != nil {
		return User{}, err
	}
	if p.Disabled != nil && *p.Disabled {
		if err := s.revokeAll(ctx, u.ID); err != nil {
			return User{}, err
		}
	}
	if len(changes) > 0 {
		s.audit(ctx, "auth.user_updated", "notice", "user "+u.Username+" updated",
			map[string]any{"username": u.Username, "user_id": u.ID, "changes": changes})
	}
	return u, nil
}

func (s *Service) revokeAll(ctx context.Context, userID string) error {
	if _, err := s.store.DeleteUserSessions(ctx, userID, ""); err != nil {
		return err
	}
	return s.store.DeleteUserTokens(ctx, userID)
}

// DeleteUser removes a user (cascading passkeys, tokens and sessions).
func (s *Service) DeleteUser(ctx context.Context, id string) error {
	u, err := s.store.GetUser(ctx, id)
	if err != nil {
		return err
	}
	if err := s.store.DeleteUser(ctx, id); err != nil {
		return err
	}
	s.audit(ctx, "auth.user_deleted", "notice", "user "+u.Username+" deleted", map[string]any{"username": u.Username, "user_id": u.ID})
	return nil
}

// ResetPassword sets a new password (generated when empty, then returned
// once), forces a change at next login and revokes the user's sessions.
func (s *Service) ResetPassword(ctx context.Context, id, password string, mustChange bool) (string, error) {
	u, err := s.store.GetUser(ctx, id)
	if err != nil {
		return "", err
	}
	if u.Provider != ProviderLocal {
		return "", contracts.Errf(contracts.ErrConflict, "this account's password is managed by "+u.Provider)
	}
	generated := ""
	if password == "" {
		generated = GeneratePassword(bootstrapPwdLen)
		password = generated
	} else if err := CheckPassword(u.Username, password); err != nil {
		return "", err
	}
	h, err := s.hasher.Hash(ctx, password)
	if err != nil {
		return "", err
	}
	if _, err := s.store.UpdateUser(ctx, id, func(x *User) error {
		x.PasswordHash, x.MustChangePassword = h, mustChange
		return nil
	}); err != nil {
		return "", err
	}
	if _, err := s.store.DeleteUserSessions(ctx, id, ""); err != nil {
		return "", err
	}
	s.limiter.Success(u.Username)
	s.audit(ctx, "auth.password_changed", "notice", "password of "+u.Username+" reset by an administrator",
		map[string]any{"username": u.Username, "user_id": u.ID, "reset": true})
	return generated, nil
}

// RevokeSessions ends every session of a user.
func (s *Service) RevokeSessions(ctx context.Context, id string) (int64, error) {
	return s.store.DeleteUserSessions(ctx, id, "")
}

// ResetPasskeys removes every passkey of a user.
func (s *Service) ResetPasskeys(ctx context.Context, id string) (int64, error) {
	u, err := s.store.GetUser(ctx, id)
	if err != nil {
		return 0, err
	}
	n, err := s.store.DeleteUserPasskeys(ctx, id)
	if err != nil {
		return 0, err
	}
	if n > 0 {
		s.audit(ctx, "auth.passkey_removed", "notice", "all passkeys of "+u.Username+" removed",
			map[string]any{"username": u.Username, "user_id": u.ID, "count": n})
	}
	return n, nil
}

// BootstrapUsername is the account created by Bootstrap.
const BootstrapUsername = "admin"

// Bootstrap ensures an enabled admin exists. When none does, it creates
// (or re-enables and resets) user "admin" with a random password that must
// be changed at first login, and returns that password. Otherwise it
// returns "".
func (s *Service) Bootstrap(ctx context.Context) (string, error) {
	n, err := s.store.CountEnabledAdmins(ctx)
	if err != nil {
		return "", err
	}
	if n > 0 {
		return "", nil
	}
	pw := GeneratePassword(bootstrapPwdLen)
	h, err := s.hasher.Hash(ctx, pw)
	if err != nil {
		return "", err
	}
	u, err := s.store.GetUserByName(ctx, BootstrapUsername)
	switch {
	case err == nil:
		if _, err := s.store.UpdateUser(ctx, u.ID, func(x *User) error {
			x.Role, x.Disabled, x.PasswordHash, x.MustChangePassword = contracts.RoleAdmin, false, h, true
			if x.Provider != ProviderLocal {
				x.Provider = ProviderLocal
			}
			return nil
		}); err != nil {
			return "", err
		}
		if _, err := s.store.DeleteUserSessions(ctx, u.ID, ""); err != nil {
			return "", err
		}
		s.audit(ctx, "auth.user_updated", "warning", "bootstrap re-enabled user admin with a new password",
			map[string]any{"username": BootstrapUsername, "user_id": u.ID, "bootstrap": true})
	case isNotFound(err):
		nu := User{Username: BootstrapUsername, DisplayName: "Administrator", Role: contracts.RoleAdmin, Provider: ProviderLocal,
			PasswordHash: h, MustChangePassword: true}
		if err := s.store.CreateUser(ctx, &nu); err != nil {
			return "", err
		}
		s.audit(ctx, "auth.user_created", "notice", "bootstrap created user admin",
			map[string]any{"username": BootstrapUsername, "user_id": nu.ID, "role": "admin", "bootstrap": true})
	default:
		return "", err
	}
	return pw, nil
}
