package bundle

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustKey(t *testing.T) *SecretKey {
	t.Helper()
	k, err := GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func baseManifest() Manifest {
	return Manifest{
		Version:   "1.5.0",
		BundleID:  "01JDBUNDLE0000000000000001",
		CreatedAt: time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC),
		Targets: []Target{
			{Kind: KindCore, Arch: "linux/arm64", Path: "payload/core/csd_1.5.0_linux_arm64.tar.gz"},
			{Kind: KindVendorProfiles, Path: "payload/vendor/profiles.tar.gz"},
			{Kind: KindPlugins, ID: "example-highlighter", Version: "0.3.0", Path: "payload/plugins/example.cspkg"},
		},
		ReleaseNotes: "notes",
	}
}

func writePayload(t *testing.T, dir string, m Manifest) {
	t.Helper()
	for i, tg := range m.Targets {
		p := filepath.Join(dir, filepath.FromSlash(tg.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, bytes.Repeat([]byte{byte('a' + i)}, 1000*(i+1)+7), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// buildBundle returns bundle bytes and the final manifest.
func buildBundle(t *testing.T, sk *SecretKey, m Manifest) ([]byte, *Manifest) {
	t.Helper()
	dir := t.TempDir()
	writePayload(t, dir, m)
	var buf bytes.Buffer
	out, err := Build(&buf, m, dir, sk)
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), out
}

func TestBuildVerifyRoundTrip(t *testing.T) {
	sk := mustKey(t)
	b, m := buildBundle(t, sk, baseManifest())
	ts := NewTrustStore(sk.Public())
	var last, total int64
	v, err := Verify(bytes.NewReader(b), ts, func(d, tot int64) { last, total = d, tot })
	if err != nil {
		t.Fatal(err)
	}
	if v.KeyID != sk.ID || v.Manifest.Version != "1.5.0" || len(v.Manifest.Targets) != 3 {
		t.Fatalf("verified = %+v", v)
	}
	if last != total || total != m.Targets[0].Size+m.Targets[1].Size+m.Targets[2].Size {
		t.Fatalf("progress %d/%d", last, total)
	}
	if !strings.Contains(v.TrustedComment, "version:1.5.0") {
		t.Fatalf("trusted comment %q", v.TrustedComment)
	}
	if _, ok := v.Target("payload/nope"); ok {
		t.Fatal("unexpected target")
	}
	// Inspect works without trust.
	im, sig, err := Inspect(bytes.NewReader(b))
	if err != nil || im.Version != "1.5.0" || sig.KeyID != sk.ID {
		t.Fatalf("inspect: %v %+v", err, im)
	}
}

func TestVerifyFileAndExtract(t *testing.T) {
	sk := mustKey(t)
	b, m := buildBundle(t, sk, baseManifest())
	dir := t.TempDir()
	p := filepath.Join(dir, "b.csdb")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	ts := NewTrustStore(sk.Public())
	if _, err := VerifyFile(p, ts, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(filepath.Join(dir, "missing"), ts, nil); err == nil {
		t.Fatal("want error for missing file")
	}
	dst := filepath.Join(dir, "out")
	tg, err := ExtractTarget(p, ts, m.Targets[1].Path, dst)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dst)
	sum := sha256.Sum256(got)
	if hex.EncodeToString(sum[:]) != tg.SHA256 {
		t.Fatal("extracted content mismatch")
	}
	if _, err := ExtractTarget(p, ts, "payload/none", dst); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("err = %v", err)
	}
	if _, err := ExtractTarget(filepath.Join(dir, "missing"), ts, "x", dst); err == nil {
		t.Fatal("want error")
	}
	if _, err := ExtractTarget(p, ts, m.Targets[1].Path, filepath.Join(dir, "nodir", "x")); err == nil {
		t.Fatal("want error for missing dst dir")
	}
}

func TestVerifyRejectsUntrusted(t *testing.T) {
	sk, other := mustKey(t), mustKey(t)
	b, _ := buildBundle(t, sk, baseManifest())
	if _, err := Verify(bytes.NewReader(b), NewTrustStore(other.Public()), nil); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("err = %v", err)
	}
	if _, err := Verify(bytes.NewReader(b), nil, nil); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("nil store err = %v", err)
	}
	ts := NewTrustStore(sk.Public())
	ts.Revoke(sk.ID)
	if _, err := Verify(bytes.NewReader(b), ts, nil); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("revoked err = %v", err)
	}
	// Same key id, different key material.
	fake := other.Public()
	fake.ID = sk.ID
	if _, err := Verify(bytes.NewReader(b), NewTrustStore(fake), nil); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("forged key err = %v", err)
	}
}

// rawBundle builds a tar from explicit entries (for malformed bundles).
type entry struct {
	name string
	typ  byte
	data []byte
	size int64 // header size override when >= 0 and data nil
}

func rawBundle(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o644, Size: int64(len(e.data))}
		if typ != tar.TypeReg {
			h.Size = 0
			h.Linkname = "x"
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			tw.Write(e.data)
		}
	}
	tw.Close()
	return buf.Bytes()
}

func signedHeader(t *testing.T, sk *SecretKey, m Manifest) (mb, sb []byte) {
	t.Helper()
	mb, _ = json.Marshal(m)
	sig, err := Sign(sk, bytes.NewReader(mb), "tc", "")
	if err != nil {
		t.Fatal(err)
	}
	return mb, sig.MarshalText()
}

func TestVerifyMalformed(t *testing.T) {
	sk := mustKey(t)
	ts := NewTrustStore(sk.Public())
	content := []byte("hello payload")
	sum := sha256.Sum256(content)
	m := Manifest{FormatVersion: 1, Product: "csd", Version: "1.0.0", CreatedAt: time.Now().UTC(),
		Targets: []Target{{Kind: KindCore, Path: "payload/a", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(content))}}}
	mb, sb := signedHeader(t, sk, m)

	bad := m
	bad.Targets = []Target{{Kind: KindCore, Path: "payload/a", SHA256: strings.Repeat("0", 64), Size: int64(len(content))}}
	bmb, bsb := signedHeader(t, sk, bad)

	cases := map[string]struct {
		entries []entry
		want    error
	}{
		"ok":             {[]entry{{name: ManifestName, data: mb}, {name: SignatureName, data: sb}, {name: "payload/a", data: content}}, nil},
		"empty":          {nil, ErrInvalidBundle},
		"order":          {[]entry{{name: SignatureName, data: sb}, {name: ManifestName, data: mb}}, ErrInvalidBundle},
		"nosig":          {[]entry{{name: ManifestName, data: mb}}, ErrInvalidBundle},
		"badsig":         {[]entry{{name: ManifestName, data: mb}, {name: SignatureName, data: []byte("junk")}}, errFormat},
		"tampered":       {[]entry{{name: ManifestName, data: append(bytes.Clone(mb), ' ')}, {name: SignatureName, data: sb}}, ErrBadSignature},
		"extra":          {[]entry{{name: ManifestName, data: mb}, {name: SignatureName, data: sb}, {name: "payload/a", data: content}, {name: "payload/b", data: content}}, ErrInvalidBundle},
		"dup":            {[]entry{{name: ManifestName, data: mb}, {name: SignatureName, data: sb}, {name: "payload/a", data: content}, {name: "payload/a", data: content}}, ErrInvalidBundle},
		"missing":        {[]entry{{name: ManifestName, data: mb}, {name: SignatureName, data: sb}}, ErrInvalidBundle},
		"symlink":        {[]entry{{name: ManifestName, data: mb}, {name: SignatureName, data: sb}, {name: "payload/a", typ: tar.TypeSymlink}}, ErrInvalidBundle},
		"size":           {[]entry{{name: ManifestName, data: mb}, {name: SignatureName, data: sb}, {name: "payload/a", data: content[:3]}}, ErrInvalidBundle},
		"digest":         {[]entry{{name: ManifestName, data: bmb}, {name: SignatureName, data: bsb}, {name: "payload/a", data: content}}, ErrDigestMismatch},
		"manifest-dir":   {[]entry{{name: ManifestName, typ: tar.TypeDir}}, ErrInvalidBundle},
		"manifest-trunc": {[]entry{{name: ManifestName, data: []byte("{")}, {name: SignatureName, data: sb}}, ErrInvalidManifest},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Verify(bytes.NewReader(rawBundle(t, c.entries)), ts, nil)
			if c.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
	// Non-tar garbage.
	if _, err := Verify(strings.NewReader("not a tar at all, definitely not"), ts, nil); err == nil {
		t.Fatal("want error")
	}
	// Signed but structurally invalid manifest.
	inv := m
	inv.Product = "other"
	imb, isb := signedHeader(t, sk, inv)
	if _, err := Verify(bytes.NewReader(rawBundle(t, []entry{{name: ManifestName, data: imb}, {name: SignatureName, data: isb}})), ts, nil); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("err = %v", err)
	}
	// Unknown manifest field.
	umb := []byte(`{"format_version":1,"unknown":true}`)
	usig, _ := Sign(sk, bytes.NewReader(umb), "", "")
	if _, err := Verify(bytes.NewReader(rawBundle(t, []entry{{name: ManifestName, data: umb}, {name: SignatureName, data: usig.MarshalText()}})), ts, nil); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("err = %v", err)
	}
	// Oversized manifest.
	if _, err := Verify(bytes.NewReader(rawBundle(t, []entry{{name: ManifestName, data: make([]byte, MaxManifestSize+1)}})), ts, nil); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("err = %v", err)
	}
}

func TestOpenTargetDigest(t *testing.T) {
	sk := mustKey(t)
	ts := NewTrustStore(sk.Public())
	content := []byte("hello payload")
	m := Manifest{FormatVersion: 1, Product: "csd", Version: "1.0.0", CreatedAt: time.Now().UTC(),
		Targets: []Target{
			{Kind: KindCore, Path: "payload/a", SHA256: strings.Repeat("0", 64), Size: int64(len(content))},
			{Kind: KindCore, Path: "payload/b", SHA256: strings.Repeat("0", 64), Size: 1},
		}}
	mb, sb := signedHeader(t, sk, m)
	b := rawBundle(t, []entry{{name: ManifestName, data: mb}, {name: SignatureName, data: sb}, {name: "payload/a", data: content}, {name: "payload/b", data: []byte("xx")}})
	_, r, err := OpenTarget(bytes.NewReader(b), ts, "payload/a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(r); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("err = %v", err)
	}
	if _, _, err := OpenTarget(bytes.NewReader(b), ts, "payload/b"); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("size mismatch err = %v", err)
	}
	if _, _, err := OpenTarget(bytes.NewReader(b), NewTrustStore(), "payload/a"); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("err = %v", err)
	}
	// Target listed but member absent.
	b2 := rawBundle(t, []entry{{name: ManifestName, data: mb}, {name: SignatureName, data: sb}})
	if _, _, err := OpenTarget(bytes.NewReader(b2), ts, "payload/a"); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("err = %v", err)
	}
	// hashReader oversize and undersize.
	hr := newHashReader(strings.NewReader("abcdef"), Target{Path: "p", Size: 3, SHA256: "x"})
	if _, err := io.ReadAll(hr); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("oversize err = %v", err)
	}
	hr = newHashReader(strings.NewReader("ab"), Target{Path: "p", Size: 3, SHA256: "x"})
	if _, err := io.ReadAll(hr); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("undersize err = %v", err)
	}
}

func TestBuildErrors(t *testing.T) {
	sk := mustKey(t)
	dir := t.TempDir()
	m := baseManifest()
	if _, err := Build(io.Discard, m, dir, sk); err == nil {
		t.Fatal("want error for missing payload")
	}
	m.Targets = []Target{{Kind: KindCore, Path: "../etc/passwd"}}
	if _, err := Build(io.Discard, m, dir, sk); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("err = %v", err)
	}
	os.MkdirAll(filepath.Join(dir, "payload", "d"), 0o755)
	m.Targets = []Target{{Kind: KindCore, Path: "payload/d"}}
	if _, err := Build(io.Discard, m, dir, sk); err == nil {
		t.Fatal("want error for directory payload")
	}
	m = baseManifest()
	writePayload(t, dir, m)
	m.Version = "bogus"
	if _, err := Build(io.Discard, m, dir, sk); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("err = %v", err)
	}
	m.Version = "1.0.0"
	if _, err := Build(io.Discard, m, dir, &SecretKey{}); err == nil {
		t.Fatal("want error for bad key")
	}
	if _, err := Build(failWriter{}, m, dir, sk); err == nil {
		t.Fatal("want write error")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriteErrors(t *testing.T) {
	bad := []FileSource{{Path: "payload/a", Size: 5, Open: func() (io.ReadCloser, error) { return nil, errors.New("open") }}}
	if err := Write(io.Discard, []byte("{}"), []byte("s"), bad); err == nil {
		t.Fatal("want open error")
	}
	short := []FileSource{{Path: "payload/a", Size: 5, Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("ab")), nil }}}
	if err := Write(io.Discard, []byte("{}"), []byte("s"), short); err == nil {
		t.Fatal("want short error")
	}
	errRead := []FileSource{{Path: "payload/a", Size: 5, Open: func() (io.ReadCloser, error) { return io.NopCloser(errReader{}), nil }}}
	if err := Write(io.Discard, []byte("{}"), []byte("s"), errRead); err == nil {
		t.Fatal("want read error")
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read") }
