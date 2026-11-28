package settingsapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"mime/multipart"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makePair(t *testing.T, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "csd.example.test"},
		NotBefore: fixedNow.Add(-time.Hour), NotAfter: notAfter,
		DNSNames: []string{"csd.example.test"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.10")}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

type part struct {
	name string
	data []byte
}

func (e *env) upload(parts ...part) resp {
	e.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, p := range parts {
		fw, err := mw.CreateFormFile(p.name, p.name+".pem")
		if err != nil {
			e.t.Fatal(err)
		}
		_, _ = fw.Write(p.data)
	}
	_ = mw.Close()
	req := httptest.NewRequest("POST", "/api/v1/settings/tls/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return e.serve(req)
}

func tlsEnv(t *testing.T, s *fakeSecrets) (*env, string) {
	dir := filepath.Join(t.TempDir(), "tls")
	return newEnv(t, func(d *Deps) { d.Secrets = s; d.TLSDir = dir }), dir
}

func TestTLSUploadHappy(t *testing.T) {
	s := &fakeSecrets{}
	e, dir := tlsEnv(t, s)
	c, k := makePair(t, fixedNow.Add(24*time.Hour))
	r := e.upload(part{"cert", c}, part{"key", k})
	if r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if bytes.Contains(r.body, []byte("PRIVATE KEY")) || bytes.Contains(r.body, k[30:60]) {
		t.Fatal("key echoed")
	}
	var out UploadedTLS
	r.decode(t, &out)
	if out.KeySecretID != "sec-01" || out.Certificate.Subject != "CN=csd.example.test" ||
		len(out.Certificate.SANs) != 2 || out.Certificate.SANs[1] != "192.0.2.10" || len(out.Certificate.FingerprintSHA256) != 64 {
		t.Fatalf("%+v", out)
	}
	if s.value != string(k) || s.kind != SecretKindTLSKey || !strings.HasPrefix(s.name, "tls-key-") {
		t.Fatalf("secret store got %q %q", s.name, s.kind)
	}
	if filepath.Dir(out.CertFile) != dir {
		t.Fatal(out.CertFile)
	}
	st, err := os.Stat(out.CertFile)
	if err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("cert file %v %v", st, err)
	}
	b, _ := os.ReadFile(out.CertFile)
	if !bytes.Equal(b, c) {
		t.Fatal("cert content")
	}
	ents, _ := os.ReadDir(dir)
	for _, en := range ents {
		if b, _ := os.ReadFile(filepath.Join(dir, en.Name())); bytes.Contains(b, []byte("PRIVATE KEY")) {
			t.Fatal("key written to TLS dir")
		}
	}
	var persisted UploadedTLS
	if ok, err := e.h.getSetting(t.Context(), KeyTLSUpload, &persisted); !ok || err != nil || persisted.KeySecretID != "sec-01" {
		t.Fatalf("persisted %+v %v", persisted, err)
	}
}

func TestTLSUploadErrors(t *testing.T) {
	c, k := makePair(t, fixedNow.Add(24*time.Hour))
	c2, _ := makePair(t, fixedNow.Add(24*time.Hour))
	expC, expK := makePair(t, fixedNow.Add(-time.Minute))
	big := bytes.Repeat([]byte("A"), MaxPEMSize+1)
	cases := []struct {
		name  string
		parts []part
		code  int
	}{
		{"mismatch", []part{{"cert", c2}, {"key", k}}, 400},
		{"missing key", []part{{"cert", c}}, 400},
		{"missing cert", []part{{"key", k}}, 400},
		{"unknown field", []part{{"cert", c}, {"key", k}, {"password", []byte("x")}}, 400},
		{"twice", []part{{"cert", c}, {"cert", c}, {"key", k}}, 400},
		{"too big", []part{{"cert", big}, {"key", k}}, 400},
		{"garbage", []part{{"cert", []byte("nope")}, {"key", []byte("nope")}}, 400},
		{"expired", []part{{"cert", expC}, {"key", expK}}, 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := tlsEnv(t, &fakeSecrets{})
			r := e.upload(tc.parts...)
			if r.code != tc.code {
				t.Fatalf("%d %s", r.code, r.body)
			}
			if bytes.Contains(r.body, []byte("PRIVATE KEY")) {
				t.Fatal("key echoed in error")
			}
		})
	}
}

func TestTLSUploadUnavailableAndBadRequests(t *testing.T) {
	c, k := makePair(t, fixedNow.Add(24*time.Hour))
	e := newEnv(t, nil)
	r := e.upload(part{"cert", c}, part{"key", k})
	if r.code != 503 || !strings.Contains(string(r.body), `"component":"vault"`) {
		t.Fatalf("no vault: %d %s", r.code, r.body)
	}
	e = newEnv(t, func(d *Deps) { d.Secrets = &fakeSecrets{} })
	if r := e.upload(part{"cert", c}, part{"key", k}); r.code != 503 || !strings.Contains(string(r.body), "tls_dir") {
		t.Fatalf("no dir: %d", r.code)
	}
	e, _ = tlsEnv(t, &fakeSecrets{err: errors.New("sealed")})
	if r := e.upload(part{"cert", c}, part{"key", k}); r.code != 503 {
		t.Fatalf("vault error: %d", r.code)
	}
	e, _ = tlsEnv(t, &fakeSecrets{})
	if r := e.do("POST", "/api/v1/settings/tls/upload", "{}", ""); r.code != 400 {
		t.Fatalf("json body: %d", r.code)
	}
	req := httptest.NewRequest("POST", "/api/v1/settings/tls/upload", strings.NewReader("--x\r\nbroken"))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	if r := e.serve(req); r.code != 400 {
		t.Fatalf("broken multipart: %d", r.code)
	}
	req = httptest.NewRequest("POST", "/api/v1/settings/tls/upload", strings.NewReader(""))
	req.Header.Set("Content-Type", "multipart/form-data")
	if r := e.serve(req); r.code != 400 {
		t.Fatalf("no boundary: %d", r.code)
	}
}

func TestTLSUploadWriteFailure(t *testing.T) {
	c, k := makePair(t, fixedNow.Add(24*time.Hour))
	file := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(file, nil, 0o600)
	e := newEnv(t, func(d *Deps) { d.Secrets = &fakeSecrets{}; d.TLSDir = filepath.Join(file, "sub") })
	if r := e.upload(part{"cert", c}, part{"key", k}); r.code != 500 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	e, _ = tlsEnv(t, &fakeSecrets{})
	_ = e.db.Close()
	if r := e.upload(part{"cert", c}, part{"key", k}); r.code != 500 {
		t.Fatalf("db closed: %d", r.code)
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a", "b.crt")
	if err := writeFileAtomic(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// rename onto a directory fails and cleans up the temp file
	if err := os.Mkdir(filepath.Join(dir, "a", "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "a", "d", "keep"), nil, 0o600)
	if err := writeFileAtomic(filepath.Join(dir, "a", "d"), []byte("x"), 0o644); err == nil {
		t.Fatal("want rename error")
	}
	ents, _ := os.ReadDir(filepath.Join(dir, "a"))
	for _, en := range ents {
		if strings.HasPrefix(en.Name(), ".upload-") {
			t.Fatal("temp file left behind")
		}
	}
}
