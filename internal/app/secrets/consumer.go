package secrets

import (
	"context"
	"fmt"
	"regexp"

	"golang.org/x/crypto/ssh"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// capability is the unexported token that authorizes plaintext access.
// Other packages cannot name, construct or copy a usable one. A Consumer
// holds a pointer to one issued by NewConsumer and registered with its vault.
type capability struct {
	vault     *Vault
	component string
}

// Consumer gives trusted in-process components plaintext access via
// callbacks. Create it only in process wiring and pass it only to trusted
// subsystems; see the package doc for what the gate does and does not
// enforce. A zero Consumer{} is rejected.
type Consumer struct {
	cap *capability
}

var componentRe = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)

// NewConsumer issues a plaintext-access capability for component (e.g.
// "ssh-client", "notify", "wifi-ap"). It fails if component is malformed or
// not on the vault's Options.Consumers allowlist.
func NewConsumer(v *Vault, component string) (*Consumer, error) {
	if v == nil {
		return nil, ErrCapability
	}
	if !componentRe.MatchString(component) {
		return nil, invalidf("invalid component name")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil, ErrClosed
	}
	if len(v.opts.Consumers) > 0 {
		ok := false
		for _, c := range v.opts.Consumers {
			if c == component {
				ok = true
				break
			}
		}
		if !ok {
			return nil, ErrCapability
		}
	}
	c := &capability{vault: v, component: component}
	v.issued[c] = struct{}{}
	return &Consumer{cap: c}, nil
}

// Component returns the component name the consumer was issued for.
func (c *Consumer) Component() string {
	if c == nil || c.cap == nil {
		return ""
	}
	return c.cap.component
}

// Plaintext is the material passed to UseSecret callbacks. Its slices are
// zeroed when the callback returns. Do not retain them or convert them to
// strings. Formatting a Plaintext prints only its kind.
type Plaintext struct {
	Kind       Kind
	Value      []byte
	Passphrase []byte // ssh_private_key only, nil otherwise
}

func (p Plaintext) String() string             { return fmt.Sprintf("Plaintext{Kind:%s %s}", p.Kind, redactedText) }
func (p Plaintext) GoString() string           { return p.String() }
func (p Plaintext) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(p.String())) }
func (p Plaintext) MarshalJSON() ([]byte, error) {
	return nil, fmt.Errorf("secrets: Plaintext must not be marshalled")
}

// Use passes the secret value to fn and zeroes it afterwards.
func (c *Consumer) Use(ctx context.Context, id string, fn func(value []byte) error) error {
	return c.UseSecret(ctx, id, func(p Plaintext) error { return fn(p.Value) })
}

// UseSecret passes value and passphrase to fn and zeroes them afterwards.
// The vault lock is not held while fn runs, so fn may do slow I/O (an SSH
// dial). Every call is audited with the component name and never the value.
func (c *Consumer) UseSecret(ctx context.Context, id string, fn func(Plaintext) error) error {
	if c == nil || c.cap == nil || c.cap.vault == nil {
		return ErrCapability
	}
	v := c.cap.vault
	v.mu.RLock()
	if err := v.checkOpen(ctx); err != nil {
		v.mu.RUnlock()
		return err
	}
	if _, ok := v.issued[c.cap]; !ok {
		v.mu.RUnlock()
		return ErrCapability
	}
	e, ok := v.index[id]
	if !ok {
		v.mu.RUnlock()
		return ErrNotFound
	}
	meta := e.meta
	sm, _, plain, err := v.readRecord(id)
	v.mu.RUnlock()
	if err != nil {
		v.emit("secret.use_failed", "error", "secret use failed", map[string]any{
			"id": id, "component": c.cap.component, "reason": "integrity"}, contracts.Principal{Name: c.cap.component, Source: contracts.SourceSystem})
		return err
	}
	defer zero(plain)
	value, pass, _ := decodePlain(plain)
	data := metaData(meta)
	data["component"] = c.cap.component
	v.emit("secret.used", "info", "secret used", data, contracts.Principal{Name: c.cap.component, Source: contracts.SourceSystem})
	return fn(Plaintext{Kind: sm.Kind, Value: value, Passphrase: pass})
}

// UseSSHSigner parses an ssh_private_key secret (using its stored passphrase)
// and passes the signer to fn. The PEM buffer is zeroed afterwards. The parsed
// key lives on in the signer until it is garbage-collected (best effort).
func (c *Consumer) UseSSHSigner(ctx context.Context, id string, fn func(ssh.Signer) error) error {
	return c.UseSecret(ctx, id, func(p Plaintext) error {
		if p.Kind != KindSSHPrivateKey {
			return invalidf("secret is not an ssh_private_key")
		}
		var s ssh.Signer
		var err error
		if len(p.Passphrase) > 0 {
			s, err = ssh.ParsePrivateKeyWithPassphrase(p.Value, p.Passphrase)
		} else {
			s, err = ssh.ParsePrivateKey(p.Value)
		}
		if err != nil {
			return invalidf("stored ssh key could not be parsed")
		}
		return fn(s)
	})
}
