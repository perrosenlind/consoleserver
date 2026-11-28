package bundle

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// DefaultTrustDir holds the public keys trusted to sign update bundles: one minisign .pub file per
// key, plus an optional "revoked" file with one key id per line ('#' comments allowed).
const DefaultTrustDir = "/etc/csd/trusted-keys"

// RevokedFile is the revocation list inside a trust directory.
const RevokedFile = "revoked"

const maxTrustedKeys = 64

// ErrUntrustedKey is returned when the signing key is unknown or revoked.
var ErrUntrustedKey = errors.New("bundle: signing key is not trusted")

// TrustStore is a set of trusted, non-revoked minisign public keys. Safe for concurrent use.
type TrustStore struct {
	mu      sync.RWMutex
	keys    map[KeyID]PublicKey
	revoked map[KeyID]bool
}

// NewTrustStore returns a store holding keys.
func NewTrustStore(keys ...PublicKey) *TrustStore {
	t := &TrustStore{keys: map[KeyID]PublicKey{}, revoked: map[KeyID]bool{}}
	for _, k := range keys {
		t.keys[k.ID] = k
	}
	return t
}

// LoadTrustDir reads every *.pub file and the revocation list in dir. A missing dir yields an empty
// store (every bundle is then rejected).
func LoadTrustDir(dir string) (*TrustStore, error) {
	t := NewTrustStore()
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".pub") {
			continue
		}
		if len(t.keys) >= maxTrustedKeys {
			return nil, fmt.Errorf("bundle: more than %d trusted keys in %s", maxTrustedKeys, dir)
		}
		data, err := readLimitedFile(filepath.Join(dir, e.Name()), maxKeyFileLen)
		if err != nil {
			return nil, err
		}
		pk, err := ParsePublicKey(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		t.keys[pk.ID] = pk
	}
	data, err := readLimitedFile(filepath.Join(dir, RevokedFile), 64<<10)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, l := range splitLines(data) {
		l = strings.TrimSpace(l)
		if i := strings.IndexByte(l, '#'); i >= 0 {
			l = strings.TrimSpace(l[:i])
		}
		if l == "" {
			continue
		}
		id, err := ParseKeyID(l)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", RevokedFile, err)
		}
		t.revoked[id] = true
	}
	return t, nil
}

func readLimitedFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() > limit {
		return nil, fmt.Errorf("bundle: %s too large", path)
	}
	b := make([]byte, st.Size())
	_, err = io.ReadFull(f, b)
	return b, err
}

// Add trusts pk (unless revoked).
func (t *TrustStore) Add(pk PublicKey) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.keys[pk.ID] = pk
}

// Revoke marks id as revoked.
func (t *TrustStore) Revoke(id KeyID) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.revoked[id] = true
}

// Lookup returns the trusted key for id.
func (t *TrustStore) Lookup(id KeyID) (PublicKey, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.revoked[id] {
		return PublicKey{}, fmt.Errorf("%w: key %s is revoked", ErrUntrustedKey, id)
	}
	pk, ok := t.keys[id]
	if !ok {
		return PublicKey{}, fmt.Errorf("%w: unknown key %s", ErrUntrustedKey, id)
	}
	return pk, nil
}

// Keys returns the trusted, non-revoked keys sorted by id.
func (t *TrustStore) Keys() []PublicKey {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]PublicKey, 0, len(t.keys))
	for id, k := range t.keys {
		if !t.revoked[id] {
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID.String() < out[j].ID.String() })
	return out
}

// Rotation lists trust changes requested by a verified bundle's manifest.
type Rotation struct {
	Add    []PublicKey
	Revoke []KeyID
}

// Empty reports whether nothing changes.
func (r Rotation) Empty() bool { return len(r.Add) == 0 && len(r.Revoke) == 0 }

// Rotation computes the trust changes a verified manifest requests: successor keys not yet known
// and revocations not yet recorded. A bundle can never revoke the key that signed it. The changes are
// authenticated because the manifest itself is signed by a currently trusted key.
func (t *TrustStore) Rotation(v *Verified) (Rotation, error) {
	var r Rotation
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, s := range v.Manifest.SuccessorKeys {
		pk, err := ParsePublicKeyBlob(s)
		if err != nil {
			return Rotation{}, err
		}
		if _, ok := t.keys[pk.ID]; ok || t.revoked[pk.ID] {
			continue
		}
		pk.Comment = "successor key " + pk.ID.String() + " announced by " + v.KeyID.String()
		r.Add = append(r.Add, pk)
	}
	for _, s := range v.Manifest.RevokedKeys {
		id, err := ParseKeyID(s)
		if err != nil {
			return Rotation{}, err
		}
		if id == v.KeyID {
			return Rotation{}, errors.New("bundle: manifest revokes its own signing key")
		}
		if !t.revoked[id] {
			r.Revoke = append(r.Revoke, id)
		}
	}
	return r, nil
}

// Apply records r in the store and, when dir is not empty, persists it: successor keys as
// <id>.pub files, revocations appended to the revoked file.
func (t *TrustStore) Apply(dir string, r Rotation) error {
	if dir != "" {
		// Explicit modes: the trust dir must stay readable by the unprivileged services that verify
		// bundles whatever the caller's umask (the host agent runs with UMask=0027).
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			return err
		}
		for _, pk := range r.Add {
			if err := writeFileAtomic(filepath.Join(dir, pk.ID.String()+".pub"), pk.MarshalText(), 0o644); err != nil {
				return err
			}
		}
		if len(r.Revoke) > 0 {
			f, err := os.OpenFile(filepath.Join(dir, RevokedFile), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
			if err != nil {
				return err
			}
			if err := f.Chmod(0o644); err != nil {
				f.Close()
				return err
			}
			for _, id := range r.Revoke {
				if _, err := fmt.Fprintln(f, id.String()); err != nil {
					f.Close()
					return err
				}
			}
			if err := f.Close(); err != nil {
				return err
			}
		}
	}
	for _, pk := range r.Add {
		t.Add(pk)
	}
	for _, id := range r.Revoke {
		t.Revoke(id)
	}
	return nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path))
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
