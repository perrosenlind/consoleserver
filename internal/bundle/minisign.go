package bundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// Minisign-compatible key and signature encoding (https://jedisct1.github.io/minisign/).
//
// Public key file:   "untrusted comment: <text>\n" + base64("Ed" || key_id[8] || pk[32]) + "\n"
// Secret key file:   "untrusted comment: <text>\n" + base64(sk blob, see below) + "\n"
// Signature file:    "untrusted comment: <text>\n" + base64("ED" || key_id[8] || sig[64]) + "\n"
//                    "trusted comment: <text>\n"   + base64(global_sig[64]) + "\n"
//
// "ED" signatures are computed over BLAKE2b-512(message) (minisign's default "prehashed" mode);
// legacy "Ed" signatures over the raw message are accepted on verification. global_sig signs
// sig[64] || trusted_comment, so the trusted comment cannot be altered.
//
// Only unencrypted secret keys (kdf_alg = 0x0000, as written by `minisign -G -W`) are supported;
// password-protected keys must be converted first. Keep signing keys offline.

const (
	untrustedPrefix = "untrusted comment: "
	trustedPrefix   = "trusted comment: "

	keyIDLen      = 8
	pubBlobLen    = 2 + keyIDLen + ed25519.PublicKeySize                            // 42
	secBlobLen    = 2 + 2 + 2 + 32 + 8 + 8 + keyIDLen + ed25519.PrivateKeySize + 32 // 158
	sigBlobLen    = 2 + keyIDLen + ed25519.SignatureSize                            // 74
	maxSigFileLen = 4 << 10
	maxKeyFileLen = 4 << 10
	maxCommentLen = 1024
)

var (
	algEd     = [2]byte{'E', 'd'} // key algorithm; legacy non-prehashed signature
	algED     = [2]byte{'E', 'D'} // prehashed signature
	algB2     = [2]byte{'B', '2'}
	kdfNone   = [2]byte{0, 0}
	errFormat = errors.New("bundle: malformed minisign data")
)

// KeyID is a minisign key identifier (8 random bytes chosen at key generation).
type KeyID [keyIDLen]byte

// String renders the key id like minisign does: 16 uppercase hex digits of the little-endian value.
func (id KeyID) String() string {
	return fmt.Sprintf("%016X", binary.LittleEndian.Uint64(id[:]))
}

// ParseKeyID parses the String form (case-insensitive).
func ParseKeyID(s string) (KeyID, error) {
	var id KeyID
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != keyIDLen {
		return id, fmt.Errorf("bundle: invalid key id %q", s)
	}
	// String prints the little-endian uint64 big-endian-first, so reverse.
	for i := range keyIDLen {
		id[i] = b[keyIDLen-1-i]
	}
	return id, nil
}

// PublicKey is a minisign Ed25519 public key.
type PublicKey struct {
	ID      KeyID
	Key     ed25519.PublicKey
	Comment string // untrusted comment (informational only)
}

// SecretKey is an unencrypted minisign Ed25519 secret key.
type SecretKey struct {
	ID      KeyID
	Key     ed25519.PrivateKey
	Comment string
}

// Public returns the matching public key.
func (s *SecretKey) Public() PublicKey {
	return PublicKey{ID: s.ID, Key: s.Key.Public().(ed25519.PublicKey), Comment: "minisign public key " + s.ID.String()}
}

// GenerateKey creates a new key pair using rnd (crypto/rand when nil).
func GenerateKey(rnd io.Reader) (*SecretKey, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	_, priv, err := ed25519.GenerateKey(rnd)
	if err != nil {
		return nil, err
	}
	var id KeyID
	if _, err := io.ReadFull(rnd, id[:]); err != nil {
		return nil, err
	}
	return &SecretKey{ID: id, Key: priv, Comment: "minisign secret key " + id.String()}, nil
}

// Blob returns base64 of the binary public key (the second line of a .pub file).
func (p PublicKey) Blob() string {
	b := make([]byte, 0, pubBlobLen)
	b = append(b, algEd[:]...)
	b = append(b, p.ID[:]...)
	b = append(b, p.Key...)
	return base64.StdEncoding.EncodeToString(b)
}

// MarshalText renders the public key in minisign .pub file format.
func (p PublicKey) MarshalText() []byte {
	c := p.Comment
	if c == "" {
		c = "minisign public key " + p.ID.String()
	}
	return []byte(untrustedPrefix + oneLine(c) + "\n" + p.Blob() + "\n")
}

// ParsePublicKeyBlob parses the base64 key line.
func ParsePublicKeyBlob(s string) (PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != pubBlobLen || [2]byte(b[:2]) != algEd {
		return PublicKey{}, fmt.Errorf("%w: public key", errFormat)
	}
	var p PublicKey
	copy(p.ID[:], b[2:2+keyIDLen])
	p.Key = ed25519.PublicKey(bytes.Clone(b[2+keyIDLen:]))
	return p, nil
}

// ParsePublicKey parses a minisign .pub file, or a bare base64 key line.
func ParsePublicKey(data []byte) (PublicKey, error) {
	if len(data) > maxKeyFileLen {
		return PublicKey{}, fmt.Errorf("%w: public key file too large", errFormat)
	}
	lines := splitLines(data)
	comment := ""
	for _, l := range lines {
		if c, ok := strings.CutPrefix(l, untrustedPrefix); ok {
			comment = c
			continue
		}
		if l == "" {
			continue
		}
		p, err := ParsePublicKeyBlob(l)
		if err != nil {
			return PublicKey{}, err
		}
		p.Comment = comment
		return p, nil
	}
	return PublicKey{}, fmt.Errorf("%w: no public key line", errFormat)
}

// MarshalText renders the secret key in (unencrypted) minisign .key file format.
func (s *SecretKey) MarshalText() []byte {
	b := make([]byte, 0, secBlobLen)
	b = append(b, algEd[:]...)
	b = append(b, kdfNone[:]...)
	b = append(b, algB2[:]...)
	b = append(b, make([]byte, 32+8+8)...) // salt, opslimit, memlimit: unused without a KDF
	b = append(b, s.ID[:]...)
	b = append(b, s.Key...)
	sum := secretChecksum(s.ID, s.Key)
	b = append(b, sum[:]...)
	c := s.Comment
	if c == "" {
		c = "minisign secret key " + s.ID.String()
	}
	return []byte(untrustedPrefix + oneLine(c) + "\n" + base64.StdEncoding.EncodeToString(b) + "\n")
}

func secretChecksum(id KeyID, key ed25519.PrivateKey) [32]byte {
	h, _ := blake2b.New256(nil)
	h.Write(algEd[:])
	h.Write(id[:])
	h.Write(key)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ParseSecretKey parses an unencrypted minisign secret key file.
func ParseSecretKey(data []byte) (*SecretKey, error) {
	if len(data) > maxKeyFileLen {
		return nil, fmt.Errorf("%w: secret key file too large", errFormat)
	}
	var blob, comment string
	for _, l := range splitLines(data) {
		if c, ok := strings.CutPrefix(l, untrustedPrefix); ok {
			comment = c
		} else if l != "" && blob == "" {
			blob = l
		}
	}
	b, err := base64.StdEncoding.DecodeString(blob)
	if err != nil || len(b) != secBlobLen || [2]byte(b[:2]) != algEd || [2]byte(b[4:6]) != algB2 {
		return nil, fmt.Errorf("%w: secret key", errFormat)
	}
	if [2]byte(b[2:4]) != kdfNone {
		return nil, errors.New("bundle: password-protected minisign keys are not supported; re-create with `minisign -G -W` or `csdctl bundle keygen`")
	}
	off := 2 + 2 + 2 + 32 + 8 + 8
	s := &SecretKey{Comment: comment}
	copy(s.ID[:], b[off:off+keyIDLen])
	off += keyIDLen
	s.Key = ed25519.PrivateKey(bytes.Clone(b[off : off+ed25519.PrivateKeySize]))
	off += ed25519.PrivateKeySize
	want := secretChecksum(s.ID, s.Key)
	if subtle.ConstantTimeCompare(want[:], b[off:off+32]) != 1 {
		return nil, fmt.Errorf("%w: secret key checksum mismatch", errFormat)
	}
	return s, nil
}

// Signature is a parsed minisign signature file.
type Signature struct {
	Prehashed        bool
	KeyID            KeyID
	Sig              []byte
	UntrustedComment string
	TrustedComment   string
	GlobalSig        []byte
}

// Sign signs message (prehashed mode) with trustedComment.
func Sign(sk *SecretKey, message io.Reader, trustedComment, untrustedComment string) (*Signature, error) {
	h, _ := blake2b.New512(nil)
	if _, err := io.Copy(h, message); err != nil {
		return nil, err
	}
	return SignDigest(sk, h.Sum(nil), trustedComment, untrustedComment)
}

// SignDigest signs a BLAKE2b-512 digest (prehashed mode).
func SignDigest(sk *SecretKey, digest []byte, trustedComment, untrustedComment string) (*Signature, error) {
	if sk == nil || len(sk.Key) != ed25519.PrivateKeySize {
		return nil, errors.New("bundle: invalid secret key")
	}
	if len(digest) != blake2b.Size {
		return nil, errors.New("bundle: digest must be BLAKE2b-512")
	}
	trustedComment, untrustedComment = oneLine(trustedComment), oneLine(untrustedComment)
	if len(trustedComment) > maxCommentLen {
		return nil, errors.New("bundle: trusted comment too long")
	}
	sig := ed25519.Sign(sk.Key, digest)
	global := ed25519.Sign(sk.Key, append(bytes.Clone(sig), trustedComment...))
	if untrustedComment == "" {
		untrustedComment = "signature from csd secret key"
	}
	return &Signature{Prehashed: true, KeyID: sk.ID, Sig: sig, UntrustedComment: untrustedComment,
		TrustedComment: trustedComment, GlobalSig: global}, nil
}

// MarshalText renders the signature in minisign .minisig format.
func (s *Signature) MarshalText() []byte {
	alg := algEd
	if s.Prehashed {
		alg = algED
	}
	b := make([]byte, 0, sigBlobLen)
	b = append(b, alg[:]...)
	b = append(b, s.KeyID[:]...)
	b = append(b, s.Sig...)
	return []byte(untrustedPrefix + oneLine(s.UntrustedComment) + "\n" +
		base64.StdEncoding.EncodeToString(b) + "\n" +
		trustedPrefix + s.TrustedComment + "\n" +
		base64.StdEncoding.EncodeToString(s.GlobalSig) + "\n")
}

// ParseSignature parses a minisign signature file.
func ParseSignature(data []byte) (*Signature, error) {
	if len(data) > maxSigFileLen {
		return nil, fmt.Errorf("%w: signature too large", errFormat)
	}
	lines := splitLines(data)
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) != 4 {
		return nil, fmt.Errorf("%w: signature must have 4 lines", errFormat)
	}
	uc, ok1 := strings.CutPrefix(lines[0], untrustedPrefix)
	tc, ok2 := strings.CutPrefix(lines[2], trustedPrefix)
	if !ok1 || !ok2 {
		return nil, fmt.Errorf("%w: signature comments", errFormat)
	}
	b, err := base64.StdEncoding.DecodeString(lines[1])
	if err != nil || len(b) != sigBlobLen {
		return nil, fmt.Errorf("%w: signature line", errFormat)
	}
	g, err := base64.StdEncoding.DecodeString(lines[3])
	if err != nil || len(g) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: global signature", errFormat)
	}
	s := &Signature{UntrustedComment: uc, TrustedComment: tc, GlobalSig: g}
	switch [2]byte(b[:2]) {
	case algED:
		s.Prehashed = true
	case algEd:
	default:
		return nil, fmt.Errorf("%w: unsupported signature algorithm", errFormat)
	}
	copy(s.KeyID[:], b[2:2+keyIDLen])
	s.Sig = bytes.Clone(b[2+keyIDLen:])
	return s, nil
}

// ErrBadSignature is returned when a signature does not verify.
var ErrBadSignature = errors.New("bundle: signature verification failed")

// Verify checks sig over message with pk, including the trusted-comment global signature.
func (s *Signature) Verify(pk PublicKey, message []byte) error {
	if s.KeyID != pk.ID {
		return fmt.Errorf("%w: signed by key %s, verifying with %s", ErrBadSignature, s.KeyID, pk.ID)
	}
	msg := message
	if s.Prehashed {
		d := blake2b.Sum512(message)
		msg = d[:]
	}
	if !ed25519.Verify(pk.Key, msg, s.Sig) {
		return ErrBadSignature
	}
	if !ed25519.Verify(pk.Key, append(bytes.Clone(s.Sig), s.TrustedComment...), s.GlobalSig) {
		return fmt.Errorf("%w: trusted comment", ErrBadSignature)
	}
	return nil
}

func splitLines(data []byte) []string {
	s := strings.ReplaceAll(string(data), "\r\n", "\n")
	return strings.Split(s, "\n")
}

func oneLine(s string) string {
	return strings.NewReplacer("\n", " ", "\r", " ").Replace(s)
}
