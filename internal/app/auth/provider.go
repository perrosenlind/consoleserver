package auth

import (
	"context"
	"errors"
	"net/http"
)

// ProviderLocal is the id (and kind) of the built-in local password provider.
const ProviderLocal = "local"

// ExternalIdentity is what any provider returns after verifying a user.
type ExternalIdentity struct {
	Provider    string
	Subject     string
	Username    string
	DisplayName string
	Groups      []string
}

// PasswordProvider verifies username+password (local now; LDAP, RADIUS later).
type PasswordProvider interface {
	ID() string
	Kind() string
	DisplayName() string
	Authenticate(ctx context.Context, username, password string) (*ExternalIdentity, error)
}

// RedirectProvider is reserved for SAML/OIDC (not implemented, ADR-028 §1).
type RedirectProvider interface {
	ID() string
	Kind() string
	DisplayName() string
	Begin(w http.ResponseWriter, r *http.Request) error
	Callback(w http.ResponseWriter, r *http.Request) (*ExternalIdentity, error)
}

// ErrBadCredentials is returned by providers for any credential failure
// (unknown user, wrong password, disabled user, no local password). Callers
// must not reveal which.
var ErrBadCredentials = errors.New("invalid username or password")

// LocalProvider verifies passwords stored in the users table.
type LocalProvider struct {
	Store  *Store
	Hasher *Hasher
	// Rehash, when set, is called after a successful verify whose stored
	// hash uses outdated parameters.
	Rehash func(ctx context.Context, userID, password string)
}

// ID implements PasswordProvider.
func (LocalProvider) ID() string { return ProviderLocal }

// Kind implements PasswordProvider.
func (LocalProvider) Kind() string { return ProviderLocal }

// DisplayName implements PasswordProvider.
func (LocalProvider) DisplayName() string { return "Local" }

// Authenticate implements PasswordProvider. Unknown users still run a
// dummy verification so timing does not reveal which names exist.
func (p LocalProvider) Authenticate(ctx context.Context, username, password string) (*ExternalIdentity, error) {
	u, err := p.Store.GetUserByName(ctx, username)
	if err != nil && !isNotFound(err) {
		return nil, err
	}
	hash := ""
	if err == nil && u.Provider == ProviderLocal {
		hash = u.PasswordHash
	}
	ok, rehash, verr := p.Hasher.Verify(ctx, hash, password)
	if verr != nil {
		return nil, verr
	}
	if err != nil || !ok || u.Disabled || u.Provider != ProviderLocal {
		return nil, ErrBadCredentials
	}
	if rehash && p.Rehash != nil {
		p.Rehash(ctx, u.ID, password)
	}
	return &ExternalIdentity{Provider: ProviderLocal, Subject: u.ExternalID, Username: u.Username, DisplayName: u.DisplayName}, nil
}
