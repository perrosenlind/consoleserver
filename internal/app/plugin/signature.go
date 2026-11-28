package plugin

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// SignatureFile is the detached signature at the root of a plugin package.
const SignatureFile = "plugin.sig"

const sigDomain = "csd-plugin-signature-v1\n"

// Signature is the content of plugin.sig.
type Signature struct {
	Algorithm string `json:"algorithm"` // "ed25519"
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"` // base64 (std) of ed25519 signature over SignedMessage
}

// SignatureStatus is the verification outcome recorded with a plugin.
type SignatureStatus struct {
	Signed  bool   `json:"signed"`            // valid signature by a trusted key
	KeyID   string `json:"key_id,omitempty"`  // signing key (also for untrusted)
	Digest  string `json:"digest"`            // hex SHA-256 package digest
	Warning string `json:"warning,omitempty"` // e.g. "unsigned", "signed by untrusted key"
}

// KeyID returns the identifier of an ed25519 public key: the first 16 hex
// chars of SHA-256(pub).
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

// ParsePublicKey parses "ed25519:<base64>" (or a bare base64 key).
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "ed25519:"))
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key: want %d bytes, got %d", ed25519.PublicKeySize, len(b))
	}
	return ed25519.PublicKey(b), nil
}

// FormatPublicKey renders a public key as "ed25519:<base64>".
func FormatPublicKey(pub ed25519.PublicKey) string {
	return "ed25519:" + base64.StdEncoding.EncodeToString(pub)
}

// TrustStore holds the ed25519 keys trusted to sign plugins.
type TrustStore struct {
	keys map[string]ed25519.PublicKey
}

// NewTrustStore builds a trust store from public keys.
func NewTrustStore(keys ...ed25519.PublicKey) *TrustStore {
	t := &TrustStore{keys: map[string]ed25519.PublicKey{}}
	for _, k := range keys {
		t.keys[KeyID(k)] = k
	}
	return t
}

// LoadTrustStore reads every *.pub file ("ed25519:<base64>") in dir. A
// missing dir yields an empty store.
func LoadTrustStore(dir string) (*TrustStore, error) {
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
		b, err := readFileLimited(filepath.Join(dir, e.Name()), 4096)
		if err != nil {
			return nil, err
		}
		k, err := ParsePublicKey(string(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		t.keys[KeyID(k)] = k
	}
	return t, nil
}

// Len returns the number of trusted keys.
func (t *TrustStore) Len() int { return len(t.keys) }

// PackageDigest computes the canonical digest of the plugin package in dir:
// SHA-256 over lines "<sha256 hex>  <slash path>\n" of every regular file
// except plugin.sig, sorted by path. Symlinks and other non-regular files
// are rejected.
func PackageDigest(dir string) (string, error) {
	type entry struct{ path, sum string }
	var files []entry
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("package contains non-regular file %s", rel)
		}
		if rel == SignatureFile {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return err
		}
		files = append(files, entry{rel, hex.EncodeToString(h.Sum(nil))})
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	h := sha256.New()
	for _, f := range files {
		fmt.Fprintf(h, "%s  %s\n", f.sum, f.path)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// SignedMessage is the byte string that is signed for a package digest.
func SignedMessage(digest string) []byte { return []byte(sigDomain + digest + "\n") }

// SignDir signs the package in dir and writes plugin.sig.
func SignDir(dir string, priv ed25519.PrivateKey) error {
	d, err := PackageDigest(dir)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	s := Signature{Algorithm: "ed25519", KeyID: KeyID(pub),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, SignedMessage(d)))}
	b, _ := json.MarshalIndent(s, "", "  ")
	return os.WriteFile(filepath.Join(dir, SignatureFile), b, 0o644)
}

// ErrBadSignature is returned for a present but invalid signature.
var ErrBadSignature = errors.New("plugin signature invalid")

// Verify checks the package in dir. A missing signature or one by an unknown
// key yields Signed=false with a warning (policy decides); a malformed
// signature, or a signature by a trusted key that does not verify, is an
// error.
func (t *TrustStore) Verify(dir string) (SignatureStatus, error) {
	d, err := PackageDigest(dir)
	if err != nil {
		return SignatureStatus{}, err
	}
	st := SignatureStatus{Digest: d}
	b, err := readFileLimited(filepath.Join(dir, SignatureFile), 4096)
	if errors.Is(err, fs.ErrNotExist) {
		st.Warning = "unsigned"
		return st, nil
	}
	if err != nil {
		return st, err
	}
	var s Signature
	if err := json.Unmarshal(b, &s); err != nil {
		return st, fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	if s.Algorithm != "ed25519" {
		return st, fmt.Errorf("%w: unsupported algorithm %q", ErrBadSignature, s.Algorithm)
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return st, fmt.Errorf("%w: malformed signature", ErrBadSignature)
	}
	st.KeyID = s.KeyID
	var pub ed25519.PublicKey
	if t != nil {
		pub = t.keys[s.KeyID]
	}
	if pub == nil {
		st.Warning = "signed by untrusted key " + s.KeyID
		return st, nil
	}
	if !ed25519.Verify(pub, SignedMessage(d), sig) {
		return st, fmt.Errorf("%w: verification failed for key %s", ErrBadSignature, s.KeyID)
	}
	st.Signed = true
	return st, nil
}
