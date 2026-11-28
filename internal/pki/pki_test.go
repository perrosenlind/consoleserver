package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newCA(t *testing.T) (*CA, string) {
	t.Helper()
	dir := t.TempDir()
	ca, err := InitCA(dir, CAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return ca, dir
}

func TestValidComponent(t *testing.T) {
	cases := map[string]bool{"agent": true, "csd-app2": true, "": false, "ca": false, "Agent": false, "1x": false, "a/b": false, "a.b": false}
	for name, want := range cases {
		if got := ValidComponent(name); got != want {
			t.Errorf("%q: got %v", name, got)
		}
	}
}

func TestPaths(t *testing.T) {
	if CADir("/s") != "/s/pki/ca" || ComponentDir("/s", "app") != "/s/pki/app" || CRLPath("/s") != "/s/pki/crl.pem" || Dir("/s") != "/s/pki" {
		t.Fatal("bad paths")
	}
	if SPIFFEID("app").String() != "spiffe://csd/app" {
		t.Fatal(SPIFFEID("app"))
	}
}

func TestIdentityFromCert(t *testing.T) {
	u := func(s string) *url.URL { v, _ := url.Parse(s); return v }
	cases := []struct {
		uris []*url.URL
		want string
		ok   bool
	}{
		{[]*url.URL{u("spiffe://csd/app")}, "app", true},
		{[]*url.URL{u("https://example.invalid"), u("spiffe://csd/broker")}, "broker", true},
		{[]*url.URL{u("spiffe://other/app")}, "", false},
		{[]*url.URL{u("spiffe://csd/app/x")}, "", false},
		{[]*url.URL{u("spiffe://csd/")}, "", false},
		{[]*url.URL{u("spiffe://csd/app"), u("spiffe://csd/broker")}, "", false},
		{nil, "", false},
	}
	for i, c := range cases {
		id, ok := IdentityFromCert(&x509.Certificate{URIs: c.uris})
		if id != c.want || ok != c.ok {
			t.Errorf("%d: got %q %v", i, id, ok)
		}
	}
	if _, ok := IdentityFromCert(nil); ok {
		t.Fatal("nil cert")
	}
}

func TestNeedsRenewal(t *testing.T) {
	nb := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := &x509.Certificate{NotBefore: nb, NotAfter: nb.Add(30 * time.Hour)}
	cases := []struct {
		at   time.Duration
		want bool
	}{{0, false}, {19 * time.Hour, false}, {20 * time.Hour, true}, {29 * time.Hour, true}, {31 * time.Hour, true}}
	for _, tc := range cases {
		if got := NeedsRenewal(c, nb.Add(tc.at)); got != tc.want {
			t.Errorf("at %v: got %v", tc.at, got)
		}
	}
}

func TestSerial(t *testing.T) {
	n := big.NewInt(0xabc)
	s := SerialString(n)
	if len(s) != 32 || s != "00000000000000000000000000000abc" {
		t.Fatal(s)
	}
	for _, in := range []string{s, "abc", "0a:bc"} {
		got, err := ParseSerial(in)
		if err != nil || got.Cmp(n) != 0 {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, in := range []string{"", "0", "xyz", "-1"} {
		if _, err := ParseSerial(in); err == nil {
			t.Errorf("%q: expected error", in)
		}
	}
}

func TestInitAndLoadCA(t *testing.T) {
	ca, dir := newCA(t)
	if _, err := InitCA(dir, CAOptions{}); !errors.Is(err, ErrCAExists) {
		t.Fatalf("second init: %v", err)
	}
	c := ca.Certificate()
	if !c.IsCA || c.KeyUsage&x509.KeyUsageCRLSign == 0 || c.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("bad CA cert %+v", c)
	}
	fi, err := os.Stat(filepath.Join(CADir(dir), "ca.key"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("ca.key mode %v %v", fi.Mode(), err)
	}
	if _, err := os.Stat(CRLPath(dir)); err != nil {
		t.Fatal("init must write an initial CRL")
	}
	ca2, err := LoadCA(dir)
	if err != nil || !ca2.Certificate().Equal(c) || string(ca2.CertPEM()) != string(ca.CertPEM()) {
		t.Fatal("reload mismatch", err)
	}
	if _, err := LoadCA(t.TempDir()); err == nil {
		t.Fatal("expected error for missing CA")
	}
}

func TestLoadCAErrors(t *testing.T) {
	_, dir := newCA(t)
	_, other := newCA(t)
	keyPath := filepath.Join(CADir(dir), "ca.key")
	otherKey, _ := os.ReadFile(filepath.Join(CADir(other), "ca.key"))
	if err := os.WriteFile(keyPath, otherKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCA(dir); err == nil {
		t.Fatal("mismatched key must fail")
	}
	_ = os.WriteFile(keyPath, []byte("junk"), 0o600)
	if _, err := LoadCA(dir); err == nil {
		t.Fatal("junk key must fail")
	}
	_ = os.Remove(keyPath)
	if _, err := LoadCA(dir); err == nil {
		t.Fatal("missing key must fail")
	}
	_ = os.WriteFile(filepath.Join(CADir(dir), "ca.pem"), []byte("junk"), 0o644)
	_ = os.WriteFile(keyPath, otherKey, 0o600)
	if _, err := LoadCA(dir); err == nil {
		t.Fatal("junk cert must fail")
	}
}

func TestIssue(t *testing.T) {
	ca, dir := newCA(t)
	iss, err := ca.IssueToDisk("broker", IssueOptions{DNSNames: []string{"broker.invalid"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1")}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseCertPEM(iss.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := IdentityFromCert(c); !ok || id != "broker" || c.Subject.CommonName != "broker" {
		t.Fatalf("identity %q", id)
	}
	if life := c.NotAfter.Sub(c.NotBefore); life != DefaultCertLifetime+NotBeforeSkew {
		t.Fatalf("lifetime %v", life)
	}
	if len(c.ExtKeyUsage) != 2 || len(c.DNSNames) != 1 || len(c.IPAddresses) != 1 {
		t.Fatalf("eku/sans %+v", c)
	}
	if _, err := c.Verify(x509.VerifyOptions{Roots: pool(ca), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
	if SerialString(c.SerialNumber) != iss.Serial {
		t.Fatal("serial mismatch")
	}
	for _, f := range []string{CertFile, KeyFile, CAFile} {
		if _, err := os.Stat(filepath.Join(ComponentDir(dir, "broker"), f)); err != nil {
			t.Fatal(err)
		}
	}
	fi, _ := os.Stat(filepath.Join(ComponentDir(dir, "broker"), KeyFile))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", fi.Mode())
	}
	if _, err := ca.Issue("CA", IssueOptions{}); err == nil {
		t.Fatal("invalid component must fail")
	}
	recs, _ := ca.List()
	if len(recs) != 1 || recs[0].Component != "broker" || recs[0].Status(time.Now()) != "valid" {
		t.Fatalf("%+v", recs)
	}
	// Lifetime is capped at the CA's expiry.
	long, _ := ca.Issue("app", IssueOptions{Lifetime: 100 * 365 * 24 * time.Hour})
	if !long.NotAfter.Equal(ca.Certificate().NotAfter) {
		t.Fatalf("not capped: %v", long.NotAfter)
	}
}

func pool(ca *CA) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Certificate())
	return p
}

func TestSignCSR(t *testing.T) {
	ca, _ := newCA(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrPEM, _ := NewCSR("app", key)
	csr, err := ParseCSR(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := ca.SignCSR(csr, "app", IssueOptions{Lifetime: time.Hour})
	if err != nil || iss.KeyPEM != nil {
		t.Fatal(err)
	}
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384, _ := NewCSR("app", k384)
	c384, _ := ParseCSR(p384)
	if _, err := ca.SignCSR(c384, "app", IssueOptions{}); err == nil {
		t.Fatal("P-384 must be rejected")
	}
	if _, err := ca.SignCSR(csr, "../x", IssueOptions{}); err == nil {
		t.Fatal("bad component must fail")
	}
	csr.Signature[len(csr.Signature)-1] ^= 0xff
	if _, err := ca.SignCSR(csr, "app", IssueOptions{}); err == nil {
		t.Fatal("bad signature must fail")
	}
	if _, err := ParseCSR([]byte("junk")); err == nil {
		t.Fatal("junk CSR")
	}
}

func TestCSRIdentity(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mk := func(cn string, uris ...string) *x509.CertificateRequest {
		var us []*url.URL
		for _, s := range uris {
			u, _ := url.Parse(s)
			us = append(us, u)
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{URIs: us, Subject: subject(cn)}, key)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificateRequest(der)
		return c
	}
	cases := []struct {
		csr  *x509.CertificateRequest
		want string
	}{
		{mk("app"), "app"},
		{mk("", "spiffe://csd/app"), "app"},
		{mk("app", "spiffe://csd/app"), "app"},
		{mk("app", "spiffe://csd/broker"), ""},
		{mk("app", "https://example.invalid"), ""},
		{mk(""), ""},
	}
	for i, c := range cases {
		id, err := csrIdentity(c.csr)
		if id != c.want || (err == nil) != (c.want != "") {
			t.Errorf("%d: %q %v", i, id, err)
		}
	}
}

func TestRevokeAndCRL(t *testing.T) {
	ca, dir := newCA(t)
	a1, _ := ca.Issue("app", IssueOptions{})
	a2, _ := ca.Issue("app", IssueOptions{})
	b1, _ := ca.Issue("broker", IssueOptions{})
	n, err := ca.RevokeTarget("app")
	if err != nil || n != 2 {
		t.Fatalf("revoke component: %d %v", n, err)
	}
	if n, err := ca.RevokeComponent("app"); err != nil || n != 0 {
		t.Fatalf("second revoke: %d %v", n, err)
	}
	data, _ := os.ReadFile(CRLPath(dir))
	rl, err := ParseCRL(data, ca.Certificate())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, e := range rl.RevokedCertificateEntries {
		got[SerialString(e.SerialNumber)] = true
	}
	if !got[a1.Serial] || !got[a2.Serial] || got[b1.Serial] {
		t.Fatalf("crl %v", got)
	}
	if _, err := ca.RevokeTarget(b1.Serial); err != nil {
		t.Fatal(err)
	}
	if err := ca.Revoke(b1.Serial); err != nil {
		t.Fatal("revoking twice is idempotent:", err)
	}
	if err := ca.Revoke("ffff"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown serial: %v", err)
	}
	if _, err := ca.RevokeTarget("nobody"); err == nil {
		t.Fatal("unknown target")
	}
	if _, err := ca.RevokeComponent("nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown component: %v", err)
	}
	if _, err := ca.RevokeComponent("Bad"); err == nil {
		t.Fatal("invalid component")
	}
	recs, _ := ca.List()
	for _, r := range recs {
		if r.Status(time.Now()) != "revoked" {
			t.Fatalf("%+v", r)
		}
	}
	// CRL numbers increase.
	c1, _ := ca.CRL()
	c2, _ := ca.CRL()
	r1, _ := ParseCRL(c1, ca.Certificate())
	r2, _ := ParseCRL(c2, ca.Certificate())
	if r2.Number.Cmp(r1.Number) <= 0 {
		t.Fatal("CRL number not increasing")
	}
	// CRL from another CA is rejected.
	other, _ := newCA(t)
	if _, err := ParseCRL(c1, other.Certificate()); err == nil {
		t.Fatal("foreign CRL accepted")
	}
	if _, err := ParseCRL([]byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"), ca.Certificate()); err == nil {
		t.Fatal("wrong PEM type accepted")
	}
}

func TestCurrentCRL(t *testing.T) {
	ca, dir := newCA(t)
	first, err := ca.CurrentCRL()
	if err != nil {
		t.Fatal(err)
	}
	again, _ := ca.CurrentCRL()
	if string(first) != string(again) {
		t.Fatal("fresh CRL must be reused")
	}
	ca.now = func() time.Time { return time.Now().Add(5 * 24 * time.Hour) }
	later, _ := ca.CurrentCRL()
	if string(later) == string(first) {
		t.Fatal("CRL past half validity must be regenerated")
	}
	_ = os.Remove(CRLPath(dir))
	if _, err := ca.CurrentCRL(); err != nil {
		t.Fatal(err)
	}
}

func TestIndexPruneAndCorrupt(t *testing.T) {
	ca, dir := newCA(t)
	_, _ = ca.Issue("app", IssueOptions{NotBefore: time.Now().Add(-72 * time.Hour), Lifetime: time.Hour})
	_, _ = ca.Issue("app", IssueOptions{})
	recs, _ := ca.List()
	if len(recs) != 1 {
		t.Fatalf("expired record not pruned: %d", len(recs))
	}
	_ = os.WriteFile(filepath.Join(CADir(dir), "index.json"), []byte("{"), 0o600)
	if _, err := ca.List(); err == nil {
		t.Fatal("corrupt index must fail")
	}
	if _, err := ca.Issue("app", IssueOptions{}); err == nil {
		t.Fatal("issue with corrupt index must fail")
	}
}

func TestRecordStatus(t *testing.T) {
	now := time.Now()
	r := Record{NotAfter: now.Add(-time.Second)}
	if r.Status(now) != "expired" {
		t.Fatal(r.Status(now))
	}
}

func TestParseHelpers(t *testing.T) {
	if _, err := ParseCertPEM([]byte("nothing")); err == nil {
		t.Fatal("expected error")
	}
	if _, err := parseKeyPEM([]byte("-----BEGIN FOO-----\nAA==\n-----END FOO-----\n")); err == nil {
		t.Fatal("expected error")
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(key)
	k, err := parseKeyPEM(pemBlock("EC PRIVATE KEY", der))
	if err != nil || !k.Equal(key) {
		t.Fatal(err)
	}
	if _, err := parseKeyPEM(pemBlock("PRIVATE KEY", []byte{1, 2})); err == nil {
		t.Fatal("expected error")
	}
	if err := WriteComponent(t.TempDir(), &Issued{Component: "ca"}); err == nil {
		t.Fatal("reserved component")
	}
	if err := writeAtomic(filepath.Join(t.TempDir(), "missing", "x"), nil, 0o600); err == nil {
		t.Fatal("expected error")
	}
}
