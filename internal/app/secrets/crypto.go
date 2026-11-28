package secrets

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const keySize = chacha20poly1305.KeySize // 32

// KDFParams are argon2id parameters, stored next to the data they protect.
type KDFParams struct {
	Alg       string `json:"alg"` // "argon2id"
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
	Salt      []byte `json:"salt"`
}

// DefaultKDFParams suit a Raspberry Pi 3: 64 MiB, 3 passes, 4 lanes.
func DefaultKDFParams() KDFParams {
	return KDFParams{Alg: "argon2id", Time: 3, MemoryKiB: 64 * 1024, Threads: 4}
}

// Upper bounds applied to KDF parameters read from untrusted input
// (imported archives, a tampered master.key). They keep a crafted file from
// exhausting memory or CPU on the reference device.
const (
	maxKDFMemoryKiB = 256 * 1024
	maxKDFTime      = 16
	maxKDFThreads   = 16
	minKDFSaltLen   = 16
	maxKDFSaltLen   = 64
)

// CheckKDFParams rejects unsupported or out-of-bounds parameters.
func CheckKDFParams(p KDFParams) error {
	switch {
	case p.Alg != "argon2id":
		return invalidf("unsupported kdf %q", p.Alg)
	case p.Time < 1 || p.Time > maxKDFTime:
		return invalidf("kdf time out of range")
	case p.MemoryKiB < 8 || p.MemoryKiB > maxKDFMemoryKiB:
		return invalidf("kdf memory out of range")
	case p.Threads < 1 || p.Threads > maxKDFThreads:
		return invalidf("kdf threads out of range")
	case len(p.Salt) < minKDFSaltLen || len(p.Salt) > maxKDFSaltLen:
		return invalidf("kdf salt length out of range")
	}
	return nil
}

// withFreshSalt returns p with a new random salt.
func withFreshSalt(p KDFParams) (KDFParams, error) {
	p.Salt = make([]byte, 16)
	if _, err := rand.Read(p.Salt); err != nil {
		return p, err
	}
	return p, nil
}

// deriveKey runs argon2id after validating params. The caller zeroes the result.
func deriveKey(pass []byte, p KDFParams) ([]byte, error) {
	if err := CheckKDFParams(p); err != nil {
		return nil, err
	}
	if len(pass) == 0 {
		return nil, invalidf("empty passphrase")
	}
	return argon2.IDKey(pass, p.Salt, p.Time, p.MemoryKiB, p.Threads, keySize), nil
}

func randomKey() ([]byte, error) {
	k := make([]byte, keySize)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

// seal encrypts with XChaCha20-Poly1305. The output is nonce||ciphertext.
func seal(key, plaintext, aad []byte) ([]byte, error) {
	a, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, a.NonceSize(), a.NonceSize()+len(plaintext)+a.Overhead())
	if _, err := rand.Read(out); err != nil {
		return nil, err
	}
	return a.Seal(out, out[:a.NonceSize()], plaintext, aad), nil
}

var errOpen = errors.New("decryption failed")

// open decrypts nonce||ciphertext.
func open(key, box, aad []byte) ([]byte, error) {
	a, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(box) < a.NonceSize()+a.Overhead() {
		return nil, errOpen
	}
	pt, err := a.Open(nil, box[:a.NonceSize()], box[a.NonceSize():], aad)
	if err != nil {
		return nil, errOpen
	}
	return pt, nil
}

// zero overwrites b (best effort; see package doc).
func zero(b []byte) { clear(b) }

// encodePlain packs value and passphrase as u32 len | bytes | u32 len | bytes.
func encodePlain(value, pass []byte) []byte {
	out := make([]byte, 8+len(value)+len(pass))
	binary.BigEndian.PutUint32(out, uint32(len(value)))
	copy(out[4:], value)
	binary.BigEndian.PutUint32(out[4+len(value):], uint32(len(pass)))
	copy(out[8+len(value):], pass)
	return out
}

// decodePlain returns sub-slices of b (no copies), so zeroing b zeroes them.
func decodePlain(b []byte) (value, pass []byte, err error) {
	if len(b) < 4 {
		return nil, nil, fmt.Errorf("short plaintext")
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n)+8 > uint64(len(b)) {
		return nil, nil, fmt.Errorf("bad plaintext length")
	}
	value = b[4 : 4+n]
	rest := b[4+n:]
	m := binary.BigEndian.Uint32(rest)
	if uint64(m)+4 != uint64(len(rest)) {
		return nil, nil, fmt.Errorf("bad plaintext length")
	}
	pass = rest[4:]
	if len(pass) == 0 {
		pass = nil
	}
	return value, pass, nil
}
