package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// adminServer serves RegisterAdmin + CRL behind AgentMatrix over mTLS.
func adminServer(t *testing.T) (*CA, string, string) {
	t.Helper()
	ca, dir := newCA(t)
	agent := rotator(t, dir, IdentityAgent, IssueOptions{}, ca)
	mux := http.NewServeMux()
	RegisterAdmin(mux, ca)
	mux.Handle(CRLURLPath, CRLHandler(ca))
	srv := httptest.NewUnstartedServer(Authorize(AgentMatrix(), mux))
	srv.Listener = tls.NewListener(srv.Listener, agent.ServerTLSConfig())
	srv.Start()
	t.Cleanup(srv.Close)
	return ca, dir, strings.Replace(srv.URL, "http://", "https://", 1)
}

func doReq(t *testing.T, c *http.Client, method, url string, body any) (int, []byte, http.Header) {
	t.Helper()
	var rd io.Reader
	if s, ok := body.(string); ok {
		rd = strings.NewReader(s)
	} else if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, url, rd)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, resp.Header
}

func TestAdminEndpoints(t *testing.T) {
	ca, dir, url := adminServer(t)
	ctl := client(rotator(t, dir, IdentityCSDCtl, IssueOptions{}, ca), IdentityAgent)
	app := client(rotator(t, dir, IdentityApp, IssueOptions{}, ca), IdentityAgent)

	// Only csdctl reaches the admin endpoints.
	if code, _, _ := doReq(t, app, "POST", url+IssuePath, contracts.PKIIssueRequest{Component: "app"}); code != 403 {
		t.Fatal("app may issue", code)
	}
	// Issue to disk on the device (no key over the wire).
	code, b, _ := doReq(t, ctl, "POST", url+IssuePath, contracts.PKIIssueRequest{Component: "broker", DNSNames: []string{"broker.invalid"}, IPAddresses: []string{"192.0.2.7"}, Lifetime: contracts.Duration(48 * time.Hour)})
	if code != 200 {
		t.Fatal(code, string(b))
	}
	var resp contracts.PKIIssueResponse
	_ = json.Unmarshal(b, &resp)
	if resp.Path != ComponentDir(dir, "broker") || resp.Certificate != "" || resp.Serial == "" || strings.Contains(string(b), "PRIVATE KEY") {
		t.Fatalf("%s", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "pki", "broker", KeyFile)); err != nil {
		t.Fatal(err)
	}
	// Issue from a CSR: only the certificate comes back.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := NewCSR("csdctl-remote", key)
	code, b, _ = doReq(t, ctl, "POST", url+IssuePath, contracts.PKIIssueRequest{Component: "csdctl-remote", CSR: string(csr)})
	if code != 200 {
		t.Fatal(code, string(b))
	}
	resp = contracts.PKIIssueResponse{}
	_ = json.Unmarshal(b, &resp)
	cert, err := ParseCertPEM([]byte(resp.Certificate))
	if err != nil || !key.PublicKey.Equal(cert.PublicKey) || resp.Path != "" {
		t.Fatalf("%v %+v", err, resp)
	}
	// Rejections.
	other, _ := NewCSR("app", key)
	for _, req := range []any{
		contracts.PKIIssueRequest{Component: "Bad"},
		contracts.PKIIssueRequest{Component: "x", CSR: "junk"},
		contracts.PKIIssueRequest{Component: "x", CSR: string(other)},
		contracts.PKIIssueRequest{Component: "x", IPAddresses: []string{"nope"}},
		contracts.PKIIssueRequest{Component: "x", Lifetime: contracts.Duration(-time.Second)},
		contracts.PKIIssueRequest{Component: "x", DNSNames: make([]string, maxAdminSANs+1)},
		`{"component":"x","bogus":1}`,
	} {
		if code, b, _ := doReq(t, ctl, "POST", url+IssuePath, req); code != 400 {
			t.Errorf("%v: %d %s", req, code, b)
		}
	}
	// List, CA, revoke.
	code, b, _ = doReq(t, ctl, "GET", url+CertsPath, nil)
	if code != 200 || !strings.Contains(string(b), `"component":"broker"`) || !strings.Contains(string(b), `"status":"valid"`) {
		t.Fatal(code, string(b))
	}
	code, b, _ = doReq(t, ctl, "GET", url+CAPath, nil)
	if code != 200 || !bytes.Equal(b, ca.CertPEM()) {
		t.Fatal(code)
	}
	code, b, _ = doReq(t, ctl, "POST", url+RevokePath, contracts.PKIRevokeRequest{Target: "broker"})
	if code != 200 || string(bytes.TrimSpace(b)) != `{"revoked":1}` {
		t.Fatal(code, string(b))
	}
	if code, _, _ := doReq(t, ctl, "POST", url+RevokePath, contracts.PKIRevokeRequest{Target: "0123456789abcdef0123456789abcdef"}); code != 404 {
		t.Fatal(code)
	}
	if code, _, _ := doReq(t, ctl, "POST", url+RevokePath, contracts.PKIRevokeRequest{Target: "zz!"}); code != 400 {
		t.Fatal(code)
	}
	if code, _, _ := doReq(t, ctl, "POST", url+RevokePath, contracts.PKIRevokeRequest{}); code != 400 {
		t.Fatal(code)
	}
	// CRL: DER by default, PEM on request, the revocation is listed.
	code, der, h := doReq(t, app, "GET", url+CRLURLPath, nil)
	if code != 200 || h.Get("Content-Type") != "application/pkix-crl" {
		t.Fatal(code, h)
	}
	rl, err := x509.ParseRevocationList(der)
	if err != nil || len(rl.RevokedCertificateEntries) != 1 {
		t.Fatalf("%v %+v", err, rl)
	}
	code, p, h := doReq(t, app, "GET", url+CRLURLPath+"?format=pem", nil)
	if blk, _ := pem.Decode(p); code != 200 || blk == nil || blk.Type != "X509 CRL" || h.Get("Content-Type") != "application/x-pem-file" {
		t.Fatal(code, h)
	}
	if code, _, _ := doReq(t, app, "GET", url+CRLURLPath+"?format=xml", nil); code != 400 {
		t.Fatal(code)
	}
}

func TestAdminOnlyWithoutTLS(t *testing.T) {
	ca, _ := newCA(t)
	mux := http.NewServeMux()
	RegisterAdmin(mux, ca)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", CertsPath, nil))
	if rec.Code != 403 {
		t.Fatal(rec.Code)
	}
}

func TestAdminHandlerErrors(t *testing.T) {
	ca, dir := newCA(t)
	// Broken index: list and disk issue fail with 500.
	_ = os.WriteFile(filepath.Join(CADir(dir), indexFile), []byte("{"), 0o600)
	rec := httptest.NewRecorder()
	certsHandler(ca).ServeHTTP(rec, httptest.NewRequest("GET", CertsPath, nil))
	if rec.Code != 500 {
		t.Fatal(rec.Code)
	}
	rec = httptest.NewRecorder()
	issueHandler(ca).ServeHTTP(rec, httptest.NewRequest("POST", IssuePath, strings.NewReader(`{"component":"x"}`)))
	if rec.Code != 500 {
		t.Fatal(rec.Code)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := NewCSR("x", key)
	b, _ := json.Marshal(contracts.PKIIssueRequest{Component: "x", CSR: string(csr)})
	rec = httptest.NewRecorder()
	issueHandler(ca).ServeHTTP(rec, httptest.NewRequest("POST", IssuePath, bytes.NewReader(b)))
	if rec.Code != 400 {
		t.Fatal(rec.Code)
	}
	// CRL generation failure.
	_ = os.Remove(CRLPath(dir))
	rec = httptest.NewRecorder()
	CRLHandler(ca).ServeHTTP(rec, httptest.NewRequest("GET", CRLURLPath, nil))
	if rec.Code != 500 {
		t.Fatal(rec.Code)
	}
}

func TestNotBeforeSkew(t *testing.T) {
	ca, _ := newCA(t)
	iss, err := ca.Issue("broker", IssueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	c, _ := ParseCertPEM(iss.CertPEM)
	now := time.Now()
	if d := now.Sub(c.NotBefore); d < NotBeforeSkew-time.Minute || d > NotBeforeSkew+time.Minute {
		t.Fatalf("NotBefore %v", c.NotBefore)
	}
	if d := c.NotAfter.Sub(now); d < DefaultCertLifetime-time.Minute {
		t.Fatalf("lifetime shortened: %v", d)
	}
	if d := now.Sub(ca.Certificate().NotBefore); d < NotBeforeSkew-time.Minute {
		t.Fatalf("CA NotBefore %v", ca.Certificate().NotBefore)
	}
	// A peer whose clock is 47 h behind accepts the chain (ADR-017).
	roots := x509.NewCertPool()
	roots.AddCert(ca.Certificate())
	if _, err := c.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now.Add(-47 * time.Hour), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
}
