package plugin

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func pkgDir(t *testing.T) string {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "plugin.yaml"), []byte("id: x"), 0o644)
	os.MkdirAll(filepath.Join(d, "data"), 0o755)
	os.WriteFile(filepath.Join(d, "data", "a.txt"), []byte("a"), 0o644)
	return d
}

func TestSignAndVerify(t *testing.T) {
	pub, priv := newKey(t)
	d := pkgDir(t)
	if err := SignDir(d, priv); err != nil {
		t.Fatal(err)
	}
	st, err := NewTrustStore(pub).Verify(d)
	if err != nil || !st.Signed || st.KeyID != KeyID(pub) || st.Warning != "" || len(st.Digest) != 64 {
		t.Fatalf("%+v %v", st, err)
	}
	// untrusted key: not signed, warning, no error
	other, _ := newKey(t)
	st, err = NewTrustStore(other).Verify(d)
	if err != nil || st.Signed || !strings.Contains(st.Warning, "untrusted") {
		t.Fatalf("%+v %v", st, err)
	}
	var nilStore *TrustStore
	if st, err := nilStore.Verify(d); err != nil || st.Signed {
		t.Fatal(st, err)
	}
	// tamper: digest changes -> bad signature
	os.WriteFile(filepath.Join(d, "data", "a.txt"), []byte("b"), 0o644)
	if _, err := NewTrustStore(pub).Verify(d); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tamper: %v", err)
	}
	// added file also changes digest
	os.WriteFile(filepath.Join(d, "data", "a.txt"), []byte("a"), 0o644)
	if _, err := NewTrustStore(pub).Verify(d); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(d, "extra"), []byte("x"), 0o644)
	if _, err := NewTrustStore(pub).Verify(d); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("extra file: %v", err)
	}
}

func TestVerifyUnsignedAndMalformed(t *testing.T) {
	pub, _ := newKey(t)
	ts := NewTrustStore(pub)
	d := pkgDir(t)
	st, err := ts.Verify(d)
	if err != nil || st.Signed || st.Warning != "unsigned" {
		t.Fatal(st, err)
	}
	for name, content := range map[string]string{
		"json": "{", "alg": `{"algorithm":"rsa","key_id":"x","signature":"AA=="}`,
		"b64": `{"algorithm":"ed25519","key_id":"x","signature":"!!"}`,
		"len": `{"algorithm":"ed25519","key_id":"x","signature":"AAAA"}`,
	} {
		os.WriteFile(filepath.Join(d, SignatureFile), []byte(content), 0o644)
		if _, err := ts.Verify(d); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
	os.Remove(filepath.Join(d, SignatureFile))
	os.MkdirAll(filepath.Join(d, SignatureFile), 0o755)
	if _, err := ts.Verify(d); err == nil {
		t.Error("sig dir accepted")
	}
}

func TestPackageDigest(t *testing.T) {
	a, b := pkgDir(t), pkgDir(t)
	da, _ := PackageDigest(a)
	db, _ := PackageDigest(b)
	if da != db {
		t.Fatal("digest not deterministic")
	}
	os.WriteFile(filepath.Join(a, SignatureFile), []byte("ignored"), 0o644)
	if d, _ := PackageDigest(a); d != da {
		t.Fatal("signature file affects digest")
	}
	os.Symlink("/etc/passwd", filepath.Join(a, "link"))
	if _, err := PackageDigest(a); err == nil {
		t.Fatal("symlink accepted")
	}
	if _, err := PackageDigest(filepath.Join(a, "missing")); err == nil {
		t.Fatal("missing dir")
	}
}

func TestKeys(t *testing.T) {
	pub, _ := newKey(t)
	s := FormatPublicKey(pub)
	got, err := ParsePublicKey(s)
	if err != nil || !got.Equal(pub) {
		t.Fatal(err)
	}
	if _, err := ParsePublicKey(base64.StdEncoding.EncodeToString(pub)); err != nil {
		t.Fatal("bare base64", err)
	}
	if _, err := ParsePublicKey("ed25519:!!"); err == nil {
		t.Fatal("bad b64")
	}
	if _, err := ParsePublicKey("ed25519:AAAA"); err == nil {
		t.Fatal("short key")
	}
	if len(KeyID(pub)) != 16 {
		t.Fatal(KeyID(pub))
	}
}

func TestLoadTrustStore(t *testing.T) {
	pub, _ := newKey(t)
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "a.pub"), []byte(FormatPublicKey(pub)+"\n"), 0o644)
	os.WriteFile(filepath.Join(d, "readme.txt"), []byte("ignored"), 0o644)
	os.MkdirAll(filepath.Join(d, "sub.pub"), 0o755)
	ts, err := LoadTrustStore(d)
	if err != nil || ts.Len() != 1 {
		t.Fatal(ts, err)
	}
	if ts, err := LoadTrustStore(filepath.Join(d, "missing")); err != nil || ts.Len() != 0 {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(d, "bad.pub"), []byte("garbage"), 0o644)
	if _, err := LoadTrustStore(d); err == nil {
		t.Fatal("bad key accepted")
	}
	f := filepath.Join(d, "a.pub")
	if _, err := LoadTrustStore(f); err == nil {
		t.Fatal("file as dir")
	}
	big := t.TempDir()
	os.WriteFile(filepath.Join(big, "big.pub"), make([]byte, 5000), 0o644)
	if _, err := LoadTrustStore(big); err == nil {
		t.Fatal("big key file")
	}
}

func TestSignDirErrors(t *testing.T) {
	_, priv := newKey(t)
	if err := SignDir(filepath.Join(t.TempDir(), "missing"), priv); err == nil {
		t.Fatal("expected error")
	}
}
