package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseFlags(t *testing.T) {
	cases := []struct {
		args   []string
		errSub string
		check  func(*options) bool
	}{
		{[]string{}, "", func(o *options) bool {
			return o.brokerURL == "https://127.0.0.1:7444" && o.agentURL == "https://127.0.0.1:7443" && strings.HasSuffix(o.pkiDir, filepath.Join("pki", "app"))
		}},
		{[]string{"--insecure-dev"}, "", func(o *options) bool {
			return o.brokerURL == "http://127.0.0.1:7444" && len(o.listens) == 1 && o.listens[0] == "127.0.0.1:8080,tls=plain"
		}},
		{[]string{"--listen", "192.0.2.10:443", "--listen", "127.0.0.1:8080,tls=plain"}, "", func(o *options) bool { return len(o.listens) == 2 && o.listens.String() != "" }},
		{[]string{"--broker-url", "http://127.0.0.1:7444"}, "requires --insecure-dev", nil},
		{[]string{"--bogus"}, "flag provided but not defined", nil},
		{[]string{"extra"}, "unexpected arguments", nil},
	}
	for _, c := range cases {
		o, err := parseFlags(c.args, &bytes.Buffer{})
		if c.errSub != "" {
			if err == nil || !strings.Contains(err.Error(), c.errSub) {
				t.Errorf("%v: %v", c.args, err)
			}
			continue
		}
		if err != nil || !c.check(o) {
			t.Errorf("%v: %+v %v", c.args, o, err)
		}
	}
	t.Setenv("CSD_STATE_DIR", "/tmp/x")
	if o, _ := parseFlags(nil, &bytes.Buffer{}); o.stateDir != "/tmp/x" {
		t.Fatal("env override")
	}
}

func TestRunErrors(t *testing.T) {
	var out, errb bytes.Buffer
	if err := run(context.Background(), []string{"--version"}, &out, &errb); err != nil || !strings.Contains(out.String(), "csd-app") {
		t.Fatal(err, out.String())
	}
	cases := []struct {
		args   []string
		errSub string
	}{
		{[]string{"--log-level", "loud", "--insecure-dev"}, "log level"},
		{[]string{"--insecure-dev", "--listen", "192.0.2.10:443"}, "only allows plain loopback"},
		{[]string{"--insecure-dev", "--listen", "127.0.0.1:0,bad"}, "key=value"},
		{[]string{"--insecure-dev", "--listen", "0.0.0.0:0,tls=plain", "--allow-wildcard"}, "only allows plain loopback"},
		{[]string{"--state-dir", t.TempDir(), "--listen", "127.0.0.1:0"}, "load app certificate"},
		{[]string{"--insecure-dev", "--broker-url", "ftp://x"}, "scheme"},
		{[]string{"--insecure-dev", "--agent-url", "ftp://x"}, "scheme"},
		{[]string{"--bogus"}, "not defined"},
	}
	for _, c := range cases {
		err := run(context.Background(), c.args, &out, &errb)
		if err == nil || !strings.Contains(err.Error(), c.errSub) {
			t.Errorf("%v: %v", c.args, err)
		}
	}
}

func TestRunInsecureDev(t *testing.T) {
	// find a free loopback port
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var errb bytes.Buffer
	go func() {
		done <- run(ctx, []string{"--insecure-dev", "--listen", addr + ",tls=plain", "--agent-url", "none",
			"--broker-url", "http://127.0.0.1:1", "--state-dir", t.TempDir(), "--log-level", "error"}, &bytes.Buffer{}, &errb)
	}()
	var res *http.Response
	var err error
	for i := 0; i < 100; i++ {
		if res, err = http.Get("http://" + addr + "/api/v1/health"); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal(res.StatusCode)
	}
	// broker down -> mapped 503
	res, _ = http.Get("http://" + addr + "/api/v1/sessions")
	res.Body.Close()
	if res.StatusCode != 503 {
		t.Fatalf("sessions with broker down: %d", res.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no graceful shutdown")
	}
}

type pkiFixture struct {
	dir     string
	caCert  *x509.Certificate
	caKey   *ecdsa.PrivateKey
	caPEM   []byte
	appCert tls.Certificate
}

func newCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func issue(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, id string, usage x509.ExtKeyUsage) ([]byte, []byte) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse("spiffe://csd/" + id)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: id}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), URIs: []*url.URL{u}, ExtKeyUsage: []x509.ExtKeyUsage{usage}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
}

func TestClientTLS(t *testing.T) {
	ca, caKey, caPEM := newCA(t)
	dir := t.TempDir()
	cp, kp := issue(t, ca, caKey, "app", x509.ExtKeyUsageClientAuth)
	_ = os.WriteFile(filepath.Join(dir, "cert.pem"), cp, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "key.pem"), kp, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "ca.pem"), caPEM, 0o600)

	serve := func(id string, signer *x509.Certificate, signerKey *ecdsa.PrivateKey) *httptest.Server {
		scp, skp := issue(t, signer, signerKey, id, x509.ExtKeyUsageServerAuth)
		sc, _ := tls.X509KeyPair(scp, skp)
		pool := x509.NewCertPool()
		pool.AddCert(ca)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(r.TLS.PeerCertificates) == 0 {
				w.WriteHeader(401)
			}
		}))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{sc}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv
	}
	get := func(cfg *tls.Config, u string) error {
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
		res, err := c.Get(u)
		if err == nil {
			res.Body.Close()
		}
		return err
	}
	cfg, err := clientTLS(dir, "broker")
	if err != nil {
		t.Fatal(err)
	}
	if err := get(cfg, serve("broker", ca, caKey).URL); err != nil {
		t.Fatalf("valid broker rejected: %v", err)
	}
	if err := get(cfg, serve("agent", ca, caKey).URL); err == nil || !strings.Contains(err.Error(), "identity") {
		t.Fatalf("wrong identity accepted: %v", err)
	}
	otherCA, otherKey, _ := newCA(t)
	if err := get(cfg, serve("broker", otherCA, otherKey).URL); err == nil {
		t.Fatal("foreign CA accepted")
	}
	if err := verifyPeer(x509.NewCertPool(), "broker")(tls.ConnectionState{}); err == nil {
		t.Fatal("no peer cert accepted")
	}

	// loader errors
	if _, err := clientTLS(t.TempDir(), "broker"); err == nil {
		t.Fatal("missing files")
	}
	bad := t.TempDir()
	_ = os.WriteFile(filepath.Join(bad, "cert.pem"), cp, 0o600)
	_ = os.WriteFile(filepath.Join(bad, "key.pem"), kp, 0o600)
	if _, err := clientTLS(bad, "broker"); err == nil || !strings.Contains(err.Error(), "CA") {
		t.Fatalf("missing ca: %v", err)
	}
	_ = os.WriteFile(filepath.Join(bad, "ca.pem"), []byte("junk"), 0o600)
	if _, err := clientTLS(bad, "broker"); err == nil {
		t.Fatal("junk ca")
	}
}
