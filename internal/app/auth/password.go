package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Argon2Params are argon2id cost parameters (memory in KiB).
type Argon2Params struct {
	Memory  uint32
	Time    uint32
	Threads uint8
	KeyLen  uint32
	SaltLen uint32
}

// DefaultArgon2 is the OWASP minimum (ADR-028 §2): ~19 MiB per hash.
var DefaultArgon2 = Argon2Params{Memory: 19456, Time: 2, Threads: 1, KeyLen: 32, SaltLen: 16}

// Bounds on stored parameters honored at verify time, so a tampered or
// foreign hash cannot make one verify allocate unbounded memory.
const (
	maxArgonMemory = 256 << 10 // 256 MiB
	maxArgonTime   = 16
)

// Hasher hashes and verifies passwords with at most Concurrency hash
// operations at a time; callers wait up to Wait for a slot and then get
// resource_limit.
type Hasher struct {
	Params Argon2Params
	sem    chan struct{}
	wait   time.Duration
}

// NewHasher returns a hasher with params (zero = DefaultArgon2),
// concurrency (<=0 = 2) and wait (<=0 = 5s).
func NewHasher(p Argon2Params, concurrency int, wait time.Duration) *Hasher {
	if p.Memory == 0 {
		p = DefaultArgon2
	}
	if concurrency <= 0 {
		concurrency = 2
	}
	if wait <= 0 {
		wait = 5 * time.Second
	}
	return &Hasher{Params: p, sem: make(chan struct{}, concurrency), wait: wait}
}

var errBusy = &contracts.Error{Code: contracts.ErrResourceLimit, Message: "too many concurrent logins; retry shortly",
	Details: map[string]any{"retry_after_s": 1}}

func (h *Hasher) acquire(ctx context.Context) error {
	t := time.NewTimer(h.wait)
	defer t.Stop()
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-t.C:
		return errBusy
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Hasher) release() { <-h.sem }

// Hash returns the PHC string for password.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()
	salt := randomBytes(int(h.Params.SaltLen))
	key := argon2.IDKey([]byte(password), salt, h.Params.Time, h.Params.Memory, h.Params.Threads, h.Params.KeyLen)
	return encodePHC(h.Params, salt, key), nil
}

func encodePHC(p Argon2Params, salt, key []byte) string {
	e := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.Memory, p.Time, p.Threads,
		e.EncodeToString(salt), e.EncodeToString(key))
}

// parsePHC decodes an argon2id PHC string.
func parsePHC(s string) (Argon2Params, []byte, []byte, error) {
	var p Argon2Params
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return p, nil, nil, errors.New("not an argon2id PHC string")
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return p, nil, nil, errors.New("unsupported argon2 version")
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.Memory, &p.Time, &p.Threads); err != nil {
		return p, nil, nil, errors.New("bad argon2 parameters")
	}
	if p.Memory == 0 || p.Memory > maxArgonMemory || p.Time == 0 || p.Time > maxArgonTime || p.Threads == 0 {
		return p, nil, nil, errors.New("argon2 parameters out of range")
	}
	e := base64.RawStdEncoding
	salt, err := e.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return p, nil, nil, errors.New("bad salt")
	}
	key, err := e.DecodeString(parts[5])
	if err != nil || len(key) < 16 || len(key) > 128 {
		return p, nil, nil, errors.New("bad hash")
	}
	p.SaltLen, p.KeyLen = uint32(len(salt)), uint32(len(key))
	return p, salt, key, nil
}

// Verify checks password against a PHC hash. needsRehash reports that the
// stored parameters differ from the current defaults. An empty or invalid
// hash runs a dummy verification (timing equalisation) and fails.
func (h *Hasher) Verify(ctx context.Context, phc, password string) (ok, needsRehash bool, err error) {
	p, salt, key, perr := parsePHC(phc)
	if perr != nil {
		p, salt, key = h.Params, make([]byte, h.Params.SaltLen), make([]byte, h.Params.KeyLen)
	}
	if err := h.acquire(ctx); err != nil {
		return false, false, err
	}
	defer h.release()
	got := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, uint32(len(key)))
	if perr != nil {
		return false, false, nil
	}
	ok = subtle.ConstantTimeCompare(got, key) == 1
	cur := h.Params
	needsRehash = p.Memory != cur.Memory || p.Time != cur.Time || p.Threads != cur.Threads || p.KeyLen != cur.KeyLen
	return ok, needsRehash, nil
}

// Password policy (ADR-028 §2): 10–256 characters, not equal to the username.
const (
	MinPasswordLen = 10
	MaxPasswordLen = 256
)

// CheckPassword validates a new password.
func CheckPassword(username, password string) error {
	n := utf8.RuneCountInString(password)
	if n < MinPasswordLen || n > MaxPasswordLen {
		return &contracts.Error{Code: contracts.ErrInvalid, Message: fmt.Sprintf("password must be %d to %d characters", MinPasswordLen, MaxPasswordLen),
			Details: map[string]any{"field": "password", "reason": "password_length"}}
	}
	if strings.EqualFold(strings.TrimSpace(password), username) {
		return &contracts.Error{Code: contracts.ErrInvalid, Message: "password must not equal the username",
			Details: map[string]any{"field": "password", "reason": "password_equals_username"}}
	}
	return nil
}

// NormalizeUsername lower-cases and trims a username.
func NormalizeUsername(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// CheckUsername validates a (normalized) username: 1–64 characters of
// [a-z0-9._@-], starting with a letter or digit.
func CheckUsername(s string) error {
	bad := &contracts.Error{Code: contracts.ErrInvalid, Message: "username must be 1-64 characters of a-z, 0-9, '.', '_', '@', '-' and start with a letter or digit",
		Details: map[string]any{"field": "username"}}
	if s == "" || len(s) > 64 {
		return bad
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case (r == '.' || r == '_' || r == '@' || r == '-') && i > 0:
		default:
			return bad
		}
	}
	return nil
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return b
}

// passwordAlphabet avoids look-alike characters (0/O, 1/l/I).
const passwordAlphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// GeneratePassword returns a random password of n characters (unbiased).
func GeneratePassword(n int) string {
	out := make([]byte, 0, n)
	limit := 256 - 256%len(passwordAlphabet)
	for len(out) < n {
		for _, b := range randomBytes(n) {
			if int(b) < limit && len(out) < n {
				out = append(out, passwordAlphabet[int(b)%len(passwordAlphabet)])
			}
		}
	}
	return string(out)
}
