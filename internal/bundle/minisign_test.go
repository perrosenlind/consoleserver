package bundle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"
)

func TestKeyIDString(t *testing.T) {
	id := KeyID{1, 2, 3, 4, 5, 6, 7, 8}
	s := id.String()
	if s != "0807060504030201" {
		t.Fatalf("String = %s", s)
	}
	back, err := ParseKeyID(strings.ToLower(s))
	if err != nil || back != id {
		t.Fatalf("ParseKeyID = %v %v", back, err)
	}
	for _, bad := range []string{"", "xyz", "0102"} {
		if _, err := ParseKeyID(bad); err == nil {
			t.Fatalf("ParseKeyID(%q) succeeded", bad)
		}
	}
}

func TestKeyRoundTrip(t *testing.T) {
	sk := mustKey(t)
	sk2, err := ParseSecretKey(sk.MarshalText())
	if err != nil {
		t.Fatal(err)
	}
	if sk2.ID != sk.ID || !bytes.Equal(sk2.Key, sk.Key) {
		t.Fatal("secret key round trip")
	}
	pk := sk.Public()
	pk2, err := ParsePublicKey(pk.MarshalText())
	if err != nil || pk2.ID != pk.ID || !bytes.Equal(pk2.Key, pk.Key) || !strings.Contains(pk2.Comment, "public key") {
		t.Fatalf("public key round trip: %v %+v", err, pk2)
	}
	// Bare base64 line.
	pk3, err := ParsePublicKey([]byte(pk.Blob()))
	if err != nil || pk3.ID != pk.ID {
		t.Fatal(err)
	}
	// Empty comment defaults.
	pk.Comment = ""
	if !strings.Contains(string(pk.MarshalText()), "minisign public key") {
		t.Fatal("default comment")
	}
	sk.Comment = ""
	if !strings.Contains(string(sk.MarshalText()), "minisign secret key") {
		t.Fatal("default secret comment")
	}
}

// A known minisign public key file shape: "Ed" + id + key.
func TestParsePublicKeyErrors(t *testing.T) {
	for name, in := range map[string]string{
		"empty":   "",
		"comment": "untrusted comment: x\n",
		"b64":     "untrusted comment: x\n!!!\n",
		"short":   base64.StdEncoding.EncodeToString([]byte("Ed1234")),
		"alg":     base64.StdEncoding.EncodeToString(append([]byte("XX"), make([]byte, 40)...)),
		"big":     strings.Repeat("a", maxKeyFileLen+1),
	} {
		if _, err := ParsePublicKey([]byte(in)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestParseSecretKeyErrors(t *testing.T) {
	sk := mustKey(t)
	text := string(sk.MarshalText())
	lines := strings.Split(text, "\n")
	raw, _ := base64.StdEncoding.DecodeString(lines[1])

	enc := bytes.Clone(raw)
	enc[2], enc[3] = 'S', 'c'
	corrupt := bytes.Clone(raw)
	corrupt[len(corrupt)-1] ^= 0xff
	for name, in := range map[string]string{
		"empty":     "",
		"big":       strings.Repeat("a", maxKeyFileLen+1),
		"short":     "untrusted comment: x\n" + base64.StdEncoding.EncodeToString(raw[:20]) + "\n",
		"encrypted": "untrusted comment: x\n" + base64.StdEncoding.EncodeToString(enc) + "\n",
		"checksum":  "untrusted comment: x\n" + base64.StdEncoding.EncodeToString(corrupt) + "\n",
	} {
		if _, err := ParseSecretKey([]byte(in)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestSignVerify(t *testing.T) {
	sk := mustKey(t)
	pk := sk.Public()
	msg := []byte("manifest bytes")
	sig, err := Sign(sk, bytes.NewReader(msg), "timestamp:1\tfile:x", "uc")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSignature(sig.MarshalText())
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.Verify(pk, msg); err != nil {
		t.Fatal(err)
	}
	if !parsed.Prehashed || parsed.TrustedComment != "timestamp:1\tfile:x" || parsed.UntrustedComment != "uc" {
		t.Fatalf("parsed = %+v", parsed)
	}
	if err := parsed.Verify(pk, append(msg, 'x')); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered msg err = %v", err)
	}
	tc := *parsed
	tc.TrustedComment = "forged"
	if err := tc.Verify(pk, msg); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered comment err = %v", err)
	}
	if err := parsed.Verify(mustKey(t).Public(), msg); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("wrong key err = %v", err)
	}
	// Legacy non-prehashed "Ed" signatures verify over the raw message.
	legacy := &Signature{KeyID: sk.ID, Sig: ed25519.Sign(sk.Key, msg), TrustedComment: "t", UntrustedComment: "u"}
	legacy.GlobalSig = ed25519.Sign(sk.Key, append(bytes.Clone(legacy.Sig), "t"...))
	lp, err := ParseSignature(legacy.MarshalText())
	if err != nil || lp.Prehashed {
		t.Fatalf("legacy parse: %v", err)
	}
	if err := lp.Verify(pk, msg); err != nil {
		t.Fatal(err)
	}
	// Default untrusted comment, newline sanitising.
	s2, _ := SignDigest(sk, make([]byte, blake2b.Size), "a\nb", "")
	if s2.TrustedComment != "a b" || s2.UntrustedComment == "" {
		t.Fatalf("s2 = %+v", s2)
	}
}

func TestSignErrors(t *testing.T) {
	sk := mustKey(t)
	if _, err := SignDigest(nil, make([]byte, 64), "", ""); err == nil {
		t.Fatal("nil key")
	}
	if _, err := SignDigest(sk, make([]byte, 32), "", ""); err == nil {
		t.Fatal("short digest")
	}
	if _, err := SignDigest(sk, make([]byte, 64), strings.Repeat("x", maxCommentLen+1), ""); err == nil {
		t.Fatal("long comment")
	}
	if _, err := Sign(sk, errReader{}, "", ""); err == nil {
		t.Fatal("read error")
	}
	if _, err := GenerateKey(bytes.NewReader(make([]byte, 10))); err == nil {
		t.Fatal("short random")
	}
	if _, err := GenerateKey(bytes.NewReader(make([]byte, 32))); err == nil {
		t.Fatal("short random for id")
	}
}

func TestParseSignatureErrors(t *testing.T) {
	sk := mustKey(t)
	sig, _ := Sign(sk, strings.NewReader("m"), "t", "u")
	lines := strings.Split(strings.TrimRight(string(sig.MarshalText()), "\n"), "\n")
	raw, _ := base64.StdEncoding.DecodeString(lines[1])
	badAlg := bytes.Clone(raw)
	badAlg[0] = 'Z'
	join := func(l ...string) string { return strings.Join(l, "\n") + "\n" }
	for name, in := range map[string]string{
		"big":       strings.Repeat("a", maxSigFileLen+1),
		"lines":     join(lines[0], lines[1]),
		"comment":   join("x", lines[1], lines[2], lines[3]),
		"tcomment":  join(lines[0], lines[1], "x", lines[3]),
		"sigline":   join(lines[0], "!!", lines[2], lines[3]),
		"globalsig": join(lines[0], lines[1], lines[2], "AAAA"),
		"alg":       join(lines[0], base64.StdEncoding.EncodeToString(badAlg), lines[2], lines[3]),
	} {
		if _, err := ParseSignature([]byte(in)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	// CRLF tolerated.
	if _, err := ParseSignature([]byte(strings.ReplaceAll(join(lines...), "\n", "\r\n"))); err != nil {
		t.Fatal(err)
	}
}

func TestTrustDir(t *testing.T) {
	dir := t.TempDir()
	a, b := mustKey(t), mustKey(t)
	os.WriteFile(filepath.Join(dir, "a.pub"), a.Public().MarshalText(), 0o644)
	os.WriteFile(filepath.Join(dir, "b.pub"), b.Public().MarshalText(), 0o644)
	os.WriteFile(filepath.Join(dir, "README"), []byte("ignored"), 0o644)
	os.Mkdir(filepath.Join(dir, "sub.pub"), 0o755)
	os.WriteFile(filepath.Join(dir, RevokedFile), []byte("# revoked\n"+b.ID.String()+" # old\n\n"), 0o644)
	ts, err := LoadTrustDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.Lookup(a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.Lookup(b.ID); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("revoked lookup err = %v", err)
	}
	if ks := ts.Keys(); len(ks) != 1 || ks[0].ID != a.ID {
		t.Fatalf("keys = %v", ks)
	}
	// Missing dir = empty store.
	empty, err := LoadTrustDir(filepath.Join(dir, "none"))
	if err != nil || len(empty.Keys()) != 0 {
		t.Fatal(err)
	}
	// Bad key file.
	bad := t.TempDir()
	os.WriteFile(filepath.Join(bad, "x.pub"), []byte("junk"), 0o644)
	if _, err := LoadTrustDir(bad); err == nil {
		t.Fatal("want error")
	}
	// Bad revoked list.
	bad2 := t.TempDir()
	os.WriteFile(filepath.Join(bad2, RevokedFile), []byte("zz\n"), 0o644)
	if _, err := LoadTrustDir(bad2); err == nil {
		t.Fatal("want error")
	}
	// Oversized key file.
	bad3 := t.TempDir()
	os.WriteFile(filepath.Join(bad3, "x.pub"), make([]byte, maxKeyFileLen+1), 0o644)
	if _, err := LoadTrustDir(bad3); err == nil {
		t.Fatal("want error")
	}
	// Not a directory.
	f := filepath.Join(dir, "a.pub")
	if _, err := LoadTrustDir(f); err == nil {
		t.Fatal("want error")
	}
	// Too many keys.
	many := t.TempDir()
	for i := 0; i <= maxTrustedKeys; i++ {
		k := mustKey(t)
		os.WriteFile(filepath.Join(many, k.ID.String()+".pub"), k.Public().MarshalText(), 0o644)
	}
	if _, err := LoadTrustDir(many); err == nil {
		t.Fatal("want too-many error")
	}
}

func TestRotation(t *testing.T) {
	cur, next, old := mustKey(t), mustKey(t), mustKey(t)
	ts := NewTrustStore(cur.Public(), old.Public())
	m := baseManifest()
	m.SuccessorKeys = []string{next.Public().Blob(), cur.Public().Blob()}
	m.RevokedKeys = []string{old.ID.String()}
	b, _ := buildBundle(t, cur, m)
	v, err := Verify(bytes.NewReader(b), ts, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ts.Rotation(v)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Add) != 1 || r.Add[0].ID != next.ID || len(r.Revoke) != 1 || r.Revoke[0] != old.ID || r.Empty() {
		t.Fatalf("rotation = %+v", r)
	}
	dir := t.TempDir()
	if err := ts.Apply(dir, r); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.Lookup(next.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.Lookup(old.ID); err == nil {
		t.Fatal("old key still trusted")
	}
	// Persisted.
	re, err := LoadTrustDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := re.Lookup(next.ID); err != nil {
		t.Fatal(err)
	}
	// Second time nothing changes.
	r2, _ := ts.Rotation(v)
	if !r2.Empty() {
		t.Fatalf("r2 = %+v", r2)
	}
	// Self revocation rejected; bad entries rejected.
	v.Manifest.RevokedKeys = []string{cur.ID.String()}
	if _, err := ts.Rotation(v); err == nil {
		t.Fatal("self revocation accepted")
	}
	v.Manifest.RevokedKeys = []string{"zz"}
	if _, err := ts.Rotation(v); err == nil {
		t.Fatal("bad revoked id accepted")
	}
	v.Manifest.RevokedKeys = nil
	v.Manifest.SuccessorKeys = []string{"junk"}
	if _, err := ts.Rotation(v); err == nil {
		t.Fatal("bad successor accepted")
	}
	// Apply without dir only updates memory; Apply into an unwritable path fails.
	if err := ts.Apply("", Rotation{Add: []PublicKey{old.Public()}}); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "afile")
	os.WriteFile(file, nil, 0o644)
	if err := ts.Apply(filepath.Join(file, "sub"), r); err == nil {
		t.Fatal("want error")
	}
	if err := ts.Apply(file, r); err == nil {
		t.Fatal("want error")
	}
	_ = time.Now
}
