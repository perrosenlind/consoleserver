package adminapi

import (
	"context"
	"errors"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/notify"
	"github.com/perrosenlind/consoleserver/internal/app/plugin"
	"github.com/perrosenlind/consoleserver/internal/app/secrets"
	"github.com/perrosenlind/consoleserver/internal/app/transfer"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Errors returned by the adapters never carry vault error text.
var (
	errNoConsumer   = contracts.Errf(contracts.ErrUnavailable, "secrets vault not configured")
	errRefNotFound  = contracts.Errf(contracts.ErrNotFound, "secret not found")
	errResolveFault = contracts.Errf(contracts.ErrUnavailable, "secret unavailable")
)

// Resolver turns secret references into plaintext for trusted in-process
// subsystems. A reference is a vault id, "name:<name>" or a bare name,
// optionally prefixed with "vault:" or "secret:" (workflow inputs use
// "vault:<name>"). Names need a Manager; without one only ids resolve.
type Resolver struct {
	c *secrets.Consumer
	m secrets.Manager
}

// NewResolver wraps a Consumer (required) and an optional Manager for
// name lookup (pass the same *secrets.Vault).
func NewResolver(c *secrets.Consumer, m secrets.Manager) *Resolver {
	if v, ok := m.(*secrets.Vault); ok && v == nil {
		m = nil
	}
	return &Resolver{c: c, m: m}
}

// resolveID maps a reference to a vault id.
func (r *Resolver) resolveID(ctx context.Context, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	for _, p := range []string{"vault:", "secret:"} {
		if s, ok := strings.CutPrefix(ref, p); ok {
			ref = s
			break
		}
	}
	if ref == "" {
		return "", errRefNotFound
	}
	if r.m == nil {
		if _, isName := strings.CutPrefix(ref, "name:"); isName || !secrets.ValidID(ref) {
			return "", errRefNotFound
		}
		return ref, nil
	}
	md, err := lookup(ctx, r.m, ref)
	if err != nil {
		return "", mapResolveErr(err)
	}
	return md.ID, nil
}

func mapResolveErr(err error) error {
	switch {
	case secrets.IsCode(err, contracts.ErrNotFound):
		return errRefNotFound
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	default:
		return errResolveFault
	}
}

// use runs fn with the plaintext of ref.
func (r *Resolver) use(ctx context.Context, ref string, fn func(secrets.Plaintext) error) error {
	if r == nil || r.c == nil {
		return errNoConsumer
	}
	id, err := r.resolveID(ctx, ref)
	if err != nil {
		return err
	}
	var cbErr error
	err = r.c.UseSecret(ctx, id, func(p secrets.Plaintext) error {
		cbErr = fn(p)
		return cbErr
	})
	if cbErr != nil {
		return cbErr
	}
	if err != nil {
		return mapResolveErr(err)
	}
	return nil
}

// Bytes returns a copy of the secret value. The caller owns and should
// zero it.
func (r *Resolver) Bytes(ctx context.Context, ref string) ([]byte, error) {
	var out []byte
	err := r.use(ctx, ref, func(p secrets.Plaintext) error {
		out = append(make([]byte, 0, len(p.Value)), p.Value...)
		return nil
	})
	return out, err
}

// String returns the value as a string. Strings cannot be zeroed; this is
// a necessary leak of the string-based workflow/notify interfaces.
func (r *Resolver) String(ctx context.Context, ref string) (string, error) {
	var out string
	err := r.use(ctx, ref, func(p secrets.Plaintext) error {
		out = string(p.Value)
		return nil
	})
	return out, err
}

// WorkflowSecrets implements workflow.SecretResolver.
type WorkflowSecrets struct{ r *Resolver }

// NewWorkflowSecrets returns a workflow.SecretResolver over the vault.
func NewWorkflowSecrets(c *secrets.Consumer, m secrets.Manager) *WorkflowSecrets {
	return &WorkflowSecrets{NewResolver(c, m)}
}

// ResolveSecret implements workflow.SecretResolver.
func (w *WorkflowSecrets) ResolveSecret(ctx context.Context, ref string) (string, error) {
	return w.r.String(ctx, ref)
}

// NotifySecrets implements notify.SecretResolver.
type NotifySecrets struct{ r *Resolver }

// NewNotifySecrets returns a notify.SecretResolver over the vault.
func NewNotifySecrets(c *secrets.Consumer, m secrets.Manager) *NotifySecrets {
	return &NotifySecrets{NewResolver(c, m)}
}

// ResolveSecret implements notify.SecretResolver.
func (n *NotifySecrets) ResolveSecret(ctx context.Context, ref string) (string, error) {
	return n.r.String(ctx, ref)
}

// PluginSecrets implements plugin.SecretService (resolve by name).
type PluginSecrets struct{ r *Resolver }

// NewPluginSecrets returns a plugin.SecretService over the vault.
func NewPluginSecrets(c *secrets.Consumer, m secrets.Manager) *PluginSecrets {
	return &PluginSecrets{NewResolver(c, m)}
}

// Resolve implements plugin.SecretService. The returned slice is a copy.
func (p *PluginSecrets) Resolve(ctx context.Context, name string) ([]byte, error) {
	return p.r.Bytes(ctx, name)
}

// TransferCredentials implements transfer.CredentialProvider. Password,
// token and generic secrets fill Password; ssh_private_key fills
// PrivateKey and Passphrase. The vault stores no username: the transfer
// request supplies it.
type TransferCredentials struct{ r *Resolver }

// NewTransferCredentials returns a transfer.CredentialProvider over the vault.
func NewTransferCredentials(c *secrets.Consumer, m secrets.Manager) *TransferCredentials {
	return &TransferCredentials{NewResolver(c, m)}
}

// Credential implements transfer.CredentialProvider.
func (t *TransferCredentials) Credential(ctx context.Context, ref string) (transfer.Credential, error) {
	var cred transfer.Credential
	err := t.r.use(ctx, ref, func(p secrets.Plaintext) error {
		switch p.Kind {
		case secrets.KindSSHPrivateKey:
			cred.PrivateKey = append(make([]byte, 0, len(p.Value)), p.Value...)
			cred.Passphrase = string(p.Passphrase)
		case secrets.KindPassword, secrets.KindToken, secrets.KindGeneric:
			cred.Password = string(p.Value)
		default:
			return contracts.Errf(contracts.ErrInvalid, "secret kind not usable as a transfer credential")
		}
		return nil
	})
	if err != nil {
		return transfer.Credential{}, err
	}
	return cred, nil
}

// Compile-time interface checks.
var (
	_ workflow.SecretResolver     = (*WorkflowSecrets)(nil)
	_ notify.SecretResolver       = (*NotifySecrets)(nil)
	_ plugin.SecretService        = (*PluginSecrets)(nil)
	_ transfer.CredentialProvider = (*TransferCredentials)(nil)
)
