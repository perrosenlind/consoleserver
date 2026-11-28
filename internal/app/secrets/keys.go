package secrets

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

const (
	masterFile     = "master.key"
	masterNextFile = "master.key.next"
	keyringFile    = "keyring.json"
	recordsDir     = "records"

	protectionNone       = "none"
	protectionPassphrase = "passphrase"
)

// masterFileV1 is the on-disk form of master.key.
type masterFileV1 struct {
	Version    int        `json:"version"`
	ID         string     `json:"id"`
	Protection string     `json:"protection"`
	Key        []byte     `json:"key,omitempty"`     // protection=none
	KDF        *KDFParams `json:"kdf,omitempty"`     // protection=passphrase
	Wrapped    []byte     `json:"wrapped,omitempty"` // nonce||ct of the key
	CreatedAt  time.Time  `json:"created_at"`
}

type masterKey struct {
	id  string
	key []byte
}

func newID(prefix string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

func masterAAD(id string) []byte { return []byte("csd-vault-master-v1\x00" + id) }

// encodeMaster serializes mk, wrapping it with pass when pass is non-empty.
func encodeMaster(mk masterKey, pass []byte, kdf KDFParams, now time.Time) ([]byte, error) {
	f := masterFileV1{Version: 1, ID: mk.id, CreatedAt: now}
	if len(pass) == 0 {
		f.Protection = protectionNone
		f.Key = mk.key
	} else {
		p, err := withFreshSalt(kdf)
		if err != nil {
			return nil, err
		}
		kek, err := deriveKey(pass, p)
		if err != nil {
			return nil, err
		}
		defer zero(kek)
		w, err := seal(kek, mk.key, masterAAD(mk.id))
		if err != nil {
			return nil, err
		}
		f.Protection = protectionPassphrase
		f.KDF = &p
		f.Wrapped = w
	}
	return json.MarshalIndent(f, "", "  ")
}

// decodeMaster parses master.key bytes, unwrapping with pass when needed.
func decodeMaster(b, pass []byte) (masterKey, error) {
	var f masterFileV1
	if err := json.Unmarshal(b, &f); err != nil {
		return masterKey{}, fmt.Errorf("master key file: %w", err)
	}
	if f.Version != 1 || f.ID == "" {
		return masterKey{}, fmt.Errorf("master key file: unsupported version")
	}
	switch f.Protection {
	case protectionNone:
		if len(f.Key) != keySize {
			return masterKey{}, fmt.Errorf("master key file: bad key length")
		}
		return masterKey{id: f.ID, key: f.Key}, nil
	case protectionPassphrase:
		if len(pass) == 0 {
			return masterKey{}, ErrLocked
		}
		if f.KDF == nil {
			return masterKey{}, fmt.Errorf("master key file: missing kdf")
		}
		kek, err := deriveKey(pass, *f.KDF)
		if err != nil {
			return masterKey{}, err
		}
		defer zero(kek)
		k, err := open(kek, f.Wrapped, masterAAD(f.ID))
		if err != nil {
			return masterKey{}, ErrBadPass
		}
		if len(k) != keySize {
			return masterKey{}, fmt.Errorf("master key file: bad key length")
		}
		return masterKey{id: f.ID, key: k}, nil
	default:
		return masterKey{}, fmt.Errorf("master key file: unknown protection %q", f.Protection)
	}
}

// checkPerm refuses group/other-accessible files or directories.
func checkPerm(path string, want os.FileMode) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&^want != 0 {
		return &permError{path: path, got: st.Mode().Perm(), want: want}
	}
	return nil
}

type permError struct {
	path      string
	got, want os.FileMode
}

func (e *permError) Error() string {
	return fmt.Sprintf("insecure permissions on %s: %#o (want %#o or stricter)", e.path, e.got, e.want)
}

// IsPermError reports whether err is an insecure-permission refusal.
func IsPermError(err error) bool {
	var pe *permError
	return errors.As(err, &pe)
}

// keyringV1 is the on-disk keyring: data keys and the fingerprint key, each
// wrapped by the master key.
type keyringV1 struct {
	Version  int            `json:"version"`
	MasterID string         `json:"master_id"`
	Active   string         `json:"active"`
	FPKey    []byte         `json:"fp_key"` // wrapped
	DataKeys []wrappedKeyV1 `json:"data_keys"`
}

type wrappedKeyV1 struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Wrapped   []byte    `json:"wrapped"`
}

func keyringAAD(masterID, keyID string) []byte {
	return []byte("csd-vault-keyring-v1\x00" + masterID + "\x00" + keyID)
}

// keyring is the unwrapped in-memory keyring.
type keyring struct {
	active  string
	fpKey   []byte
	keys    map[string][]byte
	created map[string]time.Time
	order   []string
}

func (kr *keyring) wipe() {
	zero(kr.fpKey)
	for _, k := range kr.keys {
		zero(k)
	}
}

func (kr *keyring) encode(mk masterKey) ([]byte, error) {
	f := keyringV1{Version: 1, MasterID: mk.id, Active: kr.active}
	w, err := seal(mk.key, kr.fpKey, keyringAAD(mk.id, "fp"))
	if err != nil {
		return nil, err
	}
	f.FPKey = w
	for _, id := range kr.order {
		w, err := seal(mk.key, kr.keys[id], keyringAAD(mk.id, id))
		if err != nil {
			return nil, err
		}
		f.DataKeys = append(f.DataKeys, wrappedKeyV1{ID: id, CreatedAt: kr.created[id], Wrapped: w})
	}
	return json.MarshalIndent(f, "", "  ")
}

// keyringMasterID returns the master id a keyring file was wrapped with.
func keyringMasterID(b []byte) (string, error) {
	var f keyringV1
	if err := json.Unmarshal(b, &f); err != nil {
		return "", fmt.Errorf("keyring: %w", err)
	}
	return f.MasterID, nil
}

func decodeKeyring(b []byte, mk masterKey) (*keyring, error) {
	var f keyringV1
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("keyring: %w", err)
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("keyring: unsupported version")
	}
	if f.MasterID != mk.id {
		return nil, fmt.Errorf("keyring: wrapped by master %s, have %s", f.MasterID, mk.id)
	}
	kr := &keyring{active: f.Active, keys: map[string][]byte{}, created: map[string]time.Time{}}
	fp, err := open(mk.key, f.FPKey, keyringAAD(mk.id, "fp"))
	if err != nil {
		return nil, fmt.Errorf("keyring: fingerprint key: %w", ErrIntegrity)
	}
	kr.fpKey = fp
	for _, w := range f.DataKeys {
		k, err := open(mk.key, w.Wrapped, keyringAAD(mk.id, w.ID))
		if err != nil {
			kr.wipe()
			return nil, fmt.Errorf("keyring: data key %s: %w", w.ID, ErrIntegrity)
		}
		kr.keys[w.ID] = k
		kr.created[w.ID] = w.CreatedAt
		kr.order = append(kr.order, w.ID)
	}
	if _, ok := kr.keys[kr.active]; !ok {
		kr.wipe()
		return nil, fmt.Errorf("keyring: active key %q missing", kr.active)
	}
	return kr, nil
}

func (kr *keyring) addKey(now time.Time) (string, error) {
	id, err := newID("dk_")
	if err != nil {
		return "", err
	}
	k, err := randomKey()
	if err != nil {
		return "", err
	}
	kr.keys[id] = k
	kr.created[id] = now
	kr.order = append(kr.order, id)
	kr.active = id
	return id, nil
}

// prune drops every non-active key not in used.
func (kr *keyring) prune(used map[string]bool) bool {
	changed := false
	var keep []string
	for _, id := range kr.order {
		if id == kr.active || used[id] {
			keep = append(keep, id)
			continue
		}
		zero(kr.keys[id])
		delete(kr.keys, id)
		delete(kr.created, id)
		changed = true
	}
	kr.order = keep
	return changed
}
