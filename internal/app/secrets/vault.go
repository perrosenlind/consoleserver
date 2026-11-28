package secrets

import (
	"encoding/json"
	"regexp"
	"sync"
	"time"
)

// DefaultDir is the vault location on a native install (docs/02-interfaces.md).
const DefaultDir = "/var/lib/csd/vault"

// DefaultMaxSecrets bounds the number of stored secrets.
const DefaultMaxSecrets = 4096

// Options configures Open.
type Options struct {
	// Passphrase unlocks a passphrase-protected master key. When the vault
	// is created, a non-empty Passphrase makes the new master key
	// passphrase-protected. Open does not retain the slice.
	Passphrase []byte
	// KDF sets the argon2id parameters for wrapping the master key. Zero value: DefaultKDFParams.
	KDF KDFParams
	// ExportKDF sets the argon2id parameters for ExportSealed. Zero value: DefaultKDFParams.
	ExportKDF KDFParams
	// Events receives audit events (optional).
	Events EventSink
	// Consumers, if non-empty, is the allowlist of component names NewConsumer accepts.
	Consumers []string
	// MaxSecrets bounds the number of secrets (default DefaultMaxSecrets).
	MaxSecrets int
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Vault is the encrypted secrets store. It implements Manager. Plaintext is
// available only through a *Consumer (see NewConsumer).
type Vault struct {
	dir  string
	opts Options

	mu     sync.RWMutex
	mk     masterKey
	kr     *keyring
	index  map[string]*entry
	issued map[*capability]struct{}
	closed bool
}

var _ Manager = (*Vault)(nil)

type entry struct {
	meta  Metadata
	keyID string
}

// storedMeta is the cleartext, authenticated metadata in a record file.
type storedMeta struct {
	Name          string    `json:"name"`
	Kind          Kind      `json:"kind"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	Fingerprint   string    `json:"fingerprint"`
	HasPassphrase bool      `json:"has_passphrase,omitempty"`
}

type recordV1 struct {
	Format int             `json:"format"`
	ID     string          `json:"id"`
	KeyID  string          `json:"key_id"`
	Meta   json.RawMessage `json:"meta"`
	Box    []byte          `json:"box"` // nonce||ciphertext of encodePlain(value, passphrase)
}

var idRe = regexp.MustCompile(`^sec_[0-9a-f]{32}$`)

// ValidID reports whether id has the vault's id syntax.
func ValidID(id string) bool { return idRe.MatchString(id) }

func recordAAD(id, keyID string, meta []byte) []byte {
	b := make([]byte, 0, 64+len(meta))
	b = append(b, "csd-vault-record-v1\x00"...)
	b = append(b, id...)
	b = append(b, 0)
	b = append(b, keyID...)
	b = append(b, 0)
	return append(b, meta...)
}

func isZeroKDF(p KDFParams) bool {
	return p.Alg == "" && p.Time == 0 && p.MemoryKiB == 0 && p.Threads == 0
}
