package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Kind is the type of a stored secret. It drives validation and fingerprinting.
type Kind string

const (
	KindPassword      Kind = "password"
	KindSSHPrivateKey Kind = "ssh_private_key"
	KindToken         Kind = "token"
	KindWiFiPSK       Kind = "wifi_psk"
	KindTLSPrivateKey Kind = "tls_private_key"
	KindGeneric       Kind = "generic"
)

// Kinds lists every supported kind.
func Kinds() []Kind {
	return []Kind{KindPassword, KindSSHPrivateKey, KindToken, KindWiFiPSK, KindTLSPrivateKey, KindGeneric}
}

// Valid reports whether k is a supported kind.
func (k Kind) Valid() bool {
	for _, x := range Kinds() {
		if k == x {
			return true
		}
	}
	return false
}

// Integrity states reported in Metadata.
const (
	IntegrityOK     = "ok"
	IntegrityFailed = "failed"
)

// Metadata is everything the management surface may see about a secret.
// It never contains the value, the passphrase or anything derived from them
// without a key. Fingerprint is a public-key fingerprint for key kinds and a
// keyed MAC (vault-local key) for every other kind.
type Metadata struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Kind          Kind      `json:"kind"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	Fingerprint   string    `json:"fingerprint"`
	HasPassphrase bool      `json:"has_passphrase,omitempty"` // ssh key stored with a separate passphrase
	Integrity     string    `json:"integrity"`                // "ok" or "failed" (record tampered/corrupt)
}

// PutRequest is the input to Put and Replace. Value and Passphrase are
// write-only. Every formatting and marshalling path redacts them, so a request
// that gets logged or echoed by mistake leaks nothing. The vault does not keep
// these slices; callers may zero them after the call returns.
type PutRequest struct {
	Name string
	Kind Kind
	// Value is the secret material (password, PEM key, token, PSK, ...).
	Value []byte
	// Passphrase is the optional passphrase of an encrypted ssh_private_key.
	Passphrase []byte
}

const redactedText = "[REDACTED]"

func (r PutRequest) String() string {
	return fmt.Sprintf("PutRequest{Name:%q Kind:%s Value:%s}", r.Name, r.Kind, redactedText)
}

// GoString implements fmt.GoStringer (%#v).
func (r PutRequest) GoString() string { return r.String() }

// Format makes every verb (%v, %+v, %s, %x, %q, ...) print the redacted form.
func (r PutRequest) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(r.String())) }

// MarshalJSON never emits the value.
func (r PutRequest) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Name  string `json:"name"`
		Kind  Kind   `json:"kind"`
		Value string `json:"value"`
	}{r.Name, r.Kind, redactedText})
}

// LogValue implements slog.LogValuer.
func (r PutRequest) LogValue() slog.Value {
	return slog.GroupValue(slog.String("name", r.Name), slog.String("kind", string(r.Kind)), slog.String("value", redactedText))
}

// Manager is the write-only management surface handed to the API, Web UI and
// MCP layers. It has no method that returns plaintext.
type Manager interface {
	Put(ctx context.Context, req PutRequest, p contracts.Principal) (Metadata, error)
	Replace(ctx context.Context, id string, req PutRequest, p contracts.Principal) (Metadata, error)
	Delete(ctx context.Context, id string, p contracts.Principal) error
	Get(ctx context.Context, id string) (Metadata, error)
	List(ctx context.Context) ([]Metadata, error)
}

// EventSink receives audit events. Events never contain secret values.
// Emit must not block. Implementations must drop or buffer (bounded) rather
// than stall the caller.
type EventSink interface {
	Emit(ev contracts.Event)
}

// Errors. They wrap *contracts.Error so the API layer can map them to codes.
var (
	ErrNotFound   = contracts.Errf(contracts.ErrNotFound, "secret not found")
	ErrIntegrity  = contracts.Errf(contracts.ErrInternal, "secret record failed integrity check")
	ErrLocked     = contracts.Errf(contracts.ErrLocked, "vault is locked: master passphrase required")
	ErrBadPass    = contracts.Errf(contracts.ErrForbidden, "wrong passphrase")
	ErrCapability = contracts.Errf(contracts.ErrForbidden, "invalid secrets consumer capability")
	ErrClosed     = contracts.Errf(contracts.ErrUnavailable, "vault is closed")
)

func invalidf(format string, a ...any) error {
	return &contracts.Error{Code: contracts.ErrInvalid, Message: fmt.Sprintf(format, a...)}
}

// IsCode reports whether err is (or wraps) a *contracts.Error with code c.
func IsCode(err error, c contracts.ErrorCode) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) && ce.Code == c
}
