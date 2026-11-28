package bundle

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestVerifyHeader(t *testing.T) {
	sk := mustKey(t)
	ts := NewTrustStore(sk.Public())
	b, _ := buildBundle(t, sk, baseManifest())
	v, err := Verify(bytes.NewReader(b), ts, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v.Signature == nil {
		t.Fatal("Signature not kept")
	}
	sig := v.Signature.MarshalText()
	got, err := VerifyHeader(v.ManifestBytes, sig, ts)
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyID != sk.ID || got.Manifest.Version != "1.5.0" || got.TrustedComment != v.TrustedComment {
		t.Fatalf("got %+v", got)
	}
	// Tampered manifest, untrusted key, junk signature, oversize, unknown field, invalid manifest.
	tampered := bytes.Replace(v.ManifestBytes, []byte("1.5.0"), []byte("1.5.1"), 1)
	if _, err := VerifyHeader(tampered, sig, ts); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered: %v", err)
	}
	if _, err := VerifyHeader(v.ManifestBytes, sig, NewTrustStore()); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("untrusted: %v", err)
	}
	if _, err := VerifyHeader(v.ManifestBytes, sig, nil); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("nil store: %v", err)
	}
	if _, err := VerifyHeader(v.ManifestBytes, []byte("junk"), ts); err == nil {
		t.Fatal("junk signature accepted")
	}
	if _, err := VerifyHeader(make([]byte, MaxManifestSize+1), sig, ts); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("oversize manifest: %v", err)
	}
	if _, err := VerifyHeader(v.ManifestBytes, make([]byte, maxSigFileLen+1), ts); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("oversize sig: %v", err)
	}
	if _, err := VerifyHeader([]byte(`{"bogus":1}`), sig, ts); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("unknown field: %v", err)
	}
	// A correctly signed but invalid manifest is rejected by Validate.
	bad := []byte(`{"format_version":2,"product":"csd","version":"1.0.0","created_at":"2026-01-01T00:00:00Z","targets":[]}`)
	s2, err := Sign(sk, bytes.NewReader(bad), "c", "u")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyHeader(bad, s2.MarshalText(), ts); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("invalid manifest: %v", err)
	}
}

// TestApplyModesIgnoreUmask: the trust dir and its files must stay world-readable (the unprivileged
// app verifies bundles with them) even when the writer runs with a restrictive umask.
func TestApplyModesIgnoreUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	cur, next, gone := mustKey(t), mustKey(t), mustKey(t)
	ts := NewTrustStore(cur.Public(), gone.Public())
	dir := filepath.Join(t.TempDir(), "trusted-keys")
	if err := ts.Apply(dir, Rotation{Add: []PublicKey{next.Public()}, Revoke: []KeyID{gone.ID}}); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{dir: 0o755, filepath.Join(dir, next.ID.String()+".pub"): 0o644, filepath.Join(dir, RevokedFile): 0o644} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v", p, fi.Mode().Perm(), want)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, RevokedFile))
	if !strings.Contains(string(b), gone.ID.String()) {
		t.Fatalf("revoked = %q", b)
	}
	// A revoked entry that cannot be opened for append fails Apply.
	if err := os.Remove(filepath.Join(dir, RevokedFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, RevokedFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ts.Apply(dir, Rotation{Revoke: []KeyID{cur.ID}}); err == nil {
		t.Fatal("want error")
	}
}
