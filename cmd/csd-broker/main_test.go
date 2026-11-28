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
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/backend/fake"
	"github.com/perrosenlind/consoleserver/internal/broker/client"
	"github.com/perrosenlind/consoleserver/internal/broker/session"
	"github.com/perrosenlind/consoleserver/internal/broker/sol"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var _ sol.Broker = (*session.Manager)(nil)

const adapter = "FT000001"

func TestSolFlag(t *testing.T) {
	var f solFlag
	good := []string{"adapter=FT000001,proto=rfc2217,addr=127.0.0.1:7001,max=2", "adapter=A,addr=127.0.0.1:7002"}
	for _, g := range good {
		if err := f.Set(g); err != nil {
			t.Fatal(g, err)
		}
	}
	if len(f) != 2 || f[0].proto != sol.ProtoRFC2217 || f[0].max != 2 || f[1].proto != sol.ProtoRaw {
		t.Fatalf("%+v", f)
	}
	if f.String() != "2 listeners" {
		t.Fatal(f.String())
	}
	for _, b := range []string{"adapter", "adapter=A", "addr=x", "adapter=A,addr=x,max=0", "adapter=A,addr=x,bogus=1"} {
		if err := f.Set(b); err == nil {
			t.Errorf("accepted %q", b)
		}
	}
}

func TestIsLoopback(t *testing.T) {
	for in, want := range map[string]bool{"127.0.0.1:7444": true, "[::1]:1": true, "localhost:1": true, "192.0.2.1:7444": false, "127.0.0.1": true, "example.invalid:1": false} {
		if isLoopback(in) != want {
			t.Errorf("%s", in)
		}
	}
}

func TestFlagsAndValidation(t *testing.T) {
	var buf bytes.Buffer
	if err := run(context.Background(), []string{"--version"}, &buf, nil); err != nil || !strings.Contains(buf.String(), "csd-broker") {
		t.Fatal(err, buf.String())
	}
	if err := run(context.Background(), []string{"--bogus"}, io.Discard, nil); err == nil {
		t.Fatal("bad flag")
	}
	dir := t.TempDir()
	cases := [][]string{
		{"--insecure-dev", "--listen", "192.0.2.1:7444", "--state-dir", dir},
		{"--insecure-dev", "--agent-url", "http://192.0.2.1:7443", "--state-dir", dir},
		{"--state-dir", dir}, // no PKI material
		{"--insecure-dev", "--agent-url", "ftp://127.0.0.1", "--state-dir", dir},
		{"--insecure-dev", "--listen", "127.0.0.1:-1", "--state-dir", dir},
		{"--insecure-dev", "--sol", "adapter=A,proto=bogus,addr=127.0.0.1:0", "--listen", "127.0.0.1:0", "--state-dir", dir},
	}
	for _, c := range cases {
		if err := run(context.Background(), c, io.Discard, nil); err == nil {
			t.Errorf("%v: expected error", c)
		}
	}
	if newLogger("nonsense", io.Discard) == nil {
		t.Fatal("logger")
	}
}

func TestRunInsecureDevEndToEnd(t *testing.T) {
	fb := fake.New()
	fb.AddPort(adapter)
	agent := httptest.NewServer(fake.NewAgentHandler(fb))
	defer agent.Close()
	state := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	addrc := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{"--insecure-dev", "--listen", "127.0.0.1:0", "--agent-url", agent.URL, "--state-dir", state, "--log-level", "error",
			"--sol", "adapter=" + adapter + ",proto=raw,addr=127.0.0.1:0"}, io.Discard, func(a net.Addr) { addrc <- a })
	}()
	var addr net.Addr
	select {
	case addr = <-addrc:
	case err := <-done:
		t.Fatal(err)
	}
	c, _ := client.New("http://"+addr.String(), nil)
	cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer ccancel()
	s, err := c.OpenSession(cctx, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetLogging(cctx, s.ID, true, contracts.Principal{Name: "t", Source: contracts.SourceREST}); err != nil {
		t.Fatal(err)
	}
	sub, _ := c.Attach(cctx, s.ID, contracts.Principal{Name: "t", Source: contracts.SourceREST, ClientID: "t"}, 0, false)
	for fb.StreamCount(adapter) == 0 {
		time.Sleep(time.Millisecond)
	}
	fb.InjectRX(adapter, []byte("persist me"))
	for f := range sub.Frames() {
		if f.Dir == contracts.DirRX {
			break
		}
	}
	sub.Close()
	// SSH/telnet dialing is wired (telnet to a closed port fails cleanly).
	if _, err := c.OpenSession(cctx, contracts.OpenSessionRequest{Kind: contracts.KindTelnet, Target: "127.0.0.1:1"}); err == nil {
		t.Fatal("telnet to closed port succeeded")
	}
	if _, err := c.OpenSession(cctx, contracts.OpenSessionRequest{Kind: contracts.KindSSH, Target: "bad target:x"}); err == nil {
		t.Fatal("bad ssh target accepted")
	}
	cancel() // SIGTERM equivalent
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// Logs flushed on graceful shutdown; serial port left open in the agent.
	var found bool
	filepath.Walk(filepath.Join(state, "logs"), func(p string, info os.FileInfo, err error) error {
		if err == nil && strings.HasSuffix(p, ".csl") && info.Size() > 4 {
			found = true
		}
		return nil
	})
	if !found {
		t.Fatal("no flushed log file")
	}
	if info, _ := fb.Info(adapter); !info.Open {
		t.Fatal("serial port closed on broker shutdown")
	}
}

// --- mTLS ---------------------------------------------------------------------

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

var serial struct {
	sync.Mutex
	n int64
}

func nextSerial() *big.Int {
	serial.Lock()
	defer serial.Unlock()
	serial.n++
	return big.NewInt(serial.n)
}

func newCA(t *testing.T) *ca {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: "csd test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &ca{cert: c, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (c *ca) issue(t *testing.T, name string) (certPEM, keyPEM []byte) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse("spiffe://csd/" + name)
	tpl := &x509.Certificate{SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		URIs: []*url.URL{u}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
}

func tlsCert(t *testing.T, c, k []byte) tls.Certificate {
	tc, err := tls.X509KeyPair(c, k)
	if err != nil {
		t.Fatal(err)
	}
	return tc
}

func TestRunMTLS(t *testing.T) {
	authority := newCA(t)
	state := t.TempDir()
	pk := brokerPKI(state)
	os.MkdirAll(filepath.Dir(pk.cert), 0o700)
	bc, bk := authority.issue(t, "broker")
	os.WriteFile(pk.cert, bc, 0o600)
	os.WriteFile(pk.key, bk, 0o600)
	os.WriteFile(pk.ca, authority.pem, 0o600)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(authority.pem)

	// Fake agent requiring the broker's client certificate.
	fb := fake.New()
	fb.AddPort(adapter)
	ac, ak := authority.issue(t, "agent")
	agent := httptest.NewUnstartedServer(fake.NewAgentHandler(fb))
	agent.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert(t, ac, ak)}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	agent.StartTLS()
	defer agent.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrc := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{"--listen", "127.0.0.1:0", "--agent-url", agent.URL, "--state-dir", state, "--log-level", "error"}, io.Discard, func(a net.Addr) { addrc <- a })
	}()
	var addr net.Addr
	select {
	case addr = <-addrc:
	case err := <-done:
		t.Fatal(err)
	}
	mk := func(name string) *client.Client {
		cc, ck := authority.issue(t, name)
		c, err := client.New("https://"+addr.String(), &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{tlsCert(t, cc, ck)}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer ccancel()
	app := mk("app")
	s, err := app.OpenSession(cctx, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter})
	if err != nil {
		t.Fatalf("app over mTLS: %v", err)
	}
	if s.ID == "" {
		t.Fatal("no session")
	}
	// Broker reached the agent over mTLS.
	if fb.Opens() != 1 {
		t.Fatal("agent not called")
	}
	var ce *contracts.Error
	if _, err := mk("csdctl").ListSessions(cctx); err == nil {
		t.Fatal("csdctl identity allowed")
	} else if !errorsAs(err, &ce) || ce.Code != contracts.ErrForbidden {
		t.Fatalf("want forbidden, got %v", err)
	}
	// Client without a certificate cannot connect at all.
	noCert, _ := client.New("https://"+addr.String(), &tls.Config{RootCAs: pool})
	if _, err := noCert.ListSessions(cctx); err == nil {
		t.Fatal("no-cert client allowed")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestTLSHelpers(t *testing.T) {
	authority := newCA(t)
	other := newCA(t)
	dir := t.TempDir()
	p := pkiPaths{cert: filepath.Join(dir, "c.pem"), key: filepath.Join(dir, "k.pem"), ca: filepath.Join(dir, "ca.pem")}
	if _, err := serverTLS(p); err == nil {
		t.Fatal("missing ca")
	}
	if _, err := clientTLS(p, "agent"); err == nil {
		t.Fatal("missing ca")
	}
	os.WriteFile(p.ca, []byte("junk"), 0o600)
	if _, err := p.pool(); err == nil {
		t.Fatal("junk ca")
	}
	os.WriteFile(p.ca, authority.pem, 0o600)
	if _, err := serverTLS(p); err == nil {
		t.Fatal("missing cert")
	}
	if _, err := clientTLS(p, "agent"); err == nil {
		t.Fatal("missing cert")
	}
	c, k := authority.issue(t, "broker")
	os.WriteFile(p.cert, c, 0o600)
	os.WriteFile(p.key, k, 0o600)
	cfg, err := clientTLS(p, "agent")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.GetClientCertificate(nil); err != nil {
		t.Fatal(err)
	}
	if cfg.VerifyConnection(tls.ConnectionState{}) == nil {
		t.Fatal("no peer cert accepted")
	}
	parse := func(pemBytes []byte) *x509.Certificate {
		b, _ := pem.Decode(pemBytes)
		x, _ := x509.ParseCertificate(b.Bytes)
		return x
	}
	ac, _ := authority.issue(t, "agent")
	if err := cfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{parse(ac), authority.cert}}); err != nil {
		t.Fatalf("valid agent rejected: %v", err)
	}
	wrong, _ := authority.issue(t, "app")
	if cfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{parse(wrong)}}) == nil {
		t.Fatal("wrong identity accepted")
	}
	foreign, _ := other.issue(t, "agent")
	if cfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{parse(foreign)}}) == nil {
		t.Fatal("foreign CA accepted")
	}
	if identity(&x509.Certificate{Subject: pkix.Name{CommonName: "cn-only"}}) != "cn-only" {
		t.Fatal("CN fallback")
	}
	r := httptest.NewRequest("GET", "/", nil)
	if appOnly(r) == nil {
		t.Fatal("plain request authorized")
	}
	r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{parse(wrong)}}}
	if appOnly(r) != nil {
		t.Fatal("app rejected")
	}
	_ = http.StatusOK
}

func errorsAs(err error, target **contracts.Error) bool {
	ce, ok := err.(*contracts.Error)
	if ok {
		*target = ce
	}
	return ok
}
