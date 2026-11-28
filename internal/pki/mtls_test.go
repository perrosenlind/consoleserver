package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func subject(cn string) pkix.Name { return pkix.Name{CommonName: cn} }

func pemBlock(typ string, b []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type testEnv struct {
	ca    *CA
	dir   string
	agent *Rotator
	srv   *httptest.Server
	url   string

	lastSerial atomic.Value // serial of the most recent client cert seen
}

func rotator(t *testing.T, dir, comp string, opts IssueOptions, ca *CA) *Rotator {
	t.Helper()
	if ca != nil {
		if _, err := ca.IssueToDisk(comp, opts); err != nil {
			t.Fatal(err)
		}
	}
	r, err := NewRotator(RotatorOptions{StateDir: dir, Component: comp, Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// newEnv starts an agent-like mTLS server: AgentMatrix-authorized handlers
// that echo the caller identity and serial, plus renew and CRL endpoints.
func newEnv(t *testing.T, allowed ...string) *testEnv {
	t.Helper()
	ca, dir := newCA(t)
	e := &testEnv{ca: ca, dir: dir}
	e.agent = rotator(t, dir, IdentityAgent, IssueOptions{}, ca)
	mux := http.NewServeMux()
	echo := func(w http.ResponseWriter, r *http.Request) {
		id, _ := IdentityFromContext(r.Context())
		_, _ = io.WriteString(w, id+" "+SerialString(r.TLS.PeerCertificates[0].SerialNumber))
	}
	mux.HandleFunc("/agent/v1/", echo)
	mux.Handle(RenewPath, RenewHandler(ca, IssueOptions{}))
	mux.Handle(CRLURLPath, CRLHandler(ca))
	authz := Authorize(AgentMatrix(), mux)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			e.lastSerial.Store(SerialString(r.TLS.PeerCertificates[0].SerialNumber))
		}
		authz.ServeHTTP(w, r)
	}))
	srv.Listener = tls.NewListener(srv.Listener, e.agent.ServerTLSConfig(allowed...))
	srv.Start()
	t.Cleanup(srv.Close)
	e.srv = srv
	e.url = strings.Replace(srv.URL, "http://", "https://", 1)
	return e
}

func client(r *Rotator, serverID string) *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: r.ClientTLSConfig(serverID), DisableKeepAlives: true}}
}

func get(t *testing.T, c *http.Client, url string) (int, string, error) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), nil
}

func TestMTLSAuthorization(t *testing.T) {
	e := newEnv(t)
	broker := rotator(t, e.dir, IdentityBroker, IssueOptions{}, e.ca)
	app := rotator(t, e.dir, IdentityApp, IssueOptions{}, e.ca)

	code, body, err := get(t, client(broker, IdentityAgent), e.url+"/agent/v1/serial/ports")
	if err != nil || code != 200 || !strings.HasPrefix(body, "broker ") {
		t.Fatalf("broker: %d %q %v", code, body, err)
	}
	code, body, err = get(t, client(app, IdentityAgent), e.url+"/agent/v1/serial/ports")
	if err != nil || code != http.StatusForbidden {
		t.Fatalf("app on serial: %d %q %v", code, body, err)
	}
	var env struct{ Error contracts.Error }
	if err := json.Unmarshal([]byte(body), &env); err != nil || env.Error.Code != contracts.ErrForbidden {
		t.Fatalf("envelope %q", body)
	}
	if code, _, err := get(t, client(app, IdentityAgent), e.url+"/agent/v1/usb/topology"); err != nil || code != 200 {
		t.Fatalf("app on topology: %d %v", code, err)
	}
	if code, _, _ := get(t, client(app, IdentityAgent), e.url+"/agent/v1/usb/../serial/x"); code != http.StatusForbidden {
		t.Fatalf("path traversal: %d", code)
	}
}

func TestMTLSRejections(t *testing.T) {
	e := newEnv(t)
	broker := rotator(t, e.dir, IdentityBroker, IssueOptions{}, e.ca)

	// No client certificate.
	plain := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	if _, _, err := get(t, plain, e.url+"/agent/v1/health"); err == nil {
		t.Fatal("request without client cert succeeded")
	}

	// Client certificate from a foreign CA.
	other, odir := newCA(t)
	foreign := rotator(t, odir, IdentityBroker, IssueOptions{}, other)
	// Skip server verification so any failure is the server rejecting us.
	fc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, Certificates: []tls.Certificate{*foreign.Certificate()},
	}}}
	if _, _, err := get(t, fc, e.url+"/agent/v1/health"); err == nil {
		t.Fatal("foreign client cert accepted")
	}
	// Sanity: the same raw client setup with a genuine cert is accepted.
	gc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, Certificates: []tls.Certificate{*broker.Certificate()},
	}}}
	if code, _, err := get(t, gc, e.url+"/agent/v1/health"); err != nil || code != 200 {
		t.Fatalf("genuine raw client: %d %v", code, err)
	}

	// Server identity mismatch: client expects broker, server is agent.
	if _, _, err := get(t, client(broker, IdentityBroker), e.url+"/agent/v1/health"); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("wrong server identity: %v", err)
	}

	// Expired client certificate.
	exp := rotator(t, e.dir, IdentityApp, IssueOptions{NotBefore: time.Now().Add(-2 * time.Hour), Lifetime: time.Hour}, e.ca)
	if _, _, err := get(t, client(exp, IdentityAgent), e.url+"/agent/v1/health"); err == nil {
		t.Fatal("expired cert accepted")
	}
}

func mustRead(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHandshakeAllowList(t *testing.T) {
	e := newEnv(t, IdentityApp)
	broker := rotator(t, e.dir, IdentityBroker, IssueOptions{}, e.ca)
	if _, _, err := get(t, client(broker, IdentityAgent), e.url+"/agent/v1/serial/ports"); err == nil {
		t.Fatal("broker passed an app-only handshake")
	}
	app := rotator(t, e.dir, IdentityApp, IssueOptions{}, e.ca)
	if code, _, err := get(t, client(app, IdentityAgent), e.url+"/agent/v1/health"); err != nil || code != 200 {
		t.Fatalf("%d %v", code, err)
	}
}

func TestRevocation(t *testing.T) {
	e := newEnv(t)
	broker := rotator(t, e.dir, IdentityBroker, IssueOptions{}, e.ca)
	c := client(broker, IdentityAgent)
	if code, _, err := get(t, c, e.url+"/agent/v1/health"); err != nil || code != 200 {
		t.Fatal(code, err)
	}
	if _, err := e.ca.RevokeComponent(IdentityBroker); err != nil {
		t.Fatal(err)
	}
	if err := e.agent.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !e.agent.IsRevoked(broker.Leaf().SerialNumber) {
		t.Fatal("serial not in loaded CRL")
	}
	if _, _, err := get(t, c, e.url+"/agent/v1/health"); err == nil {
		t.Fatal("revoked client accepted")
	}

	// Missing or corrupt CRL keeps the previously loaded revocations.
	_ = os.Remove(CRLPath(e.dir))
	if err := e.agent.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(CRLPath(e.dir), []byte("junk"), 0o644)
	if err := e.agent.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !e.agent.IsRevoked(broker.Leaf().SerialNumber) {
		t.Fatal("revocation forgotten after CRL loss")
	}

	// A revoked server is rejected by the client.
	app := rotator(t, e.dir, IdentityApp, IssueOptions{}, e.ca)
	if _, err := e.ca.RevokeComponent(IdentityAgent); err != nil {
		t.Fatal(err)
	}
	if err := app.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := get(t, client(app, IdentityAgent), e.url+"/agent/v1/health"); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked server accepted: %v", err)
	}
}

func TestStaleCRLStillEnforced(t *testing.T) {
	e := newEnv(t)
	broker := rotator(t, e.dir, IdentityBroker, IssueOptions{}, e.ca)
	_, _ = e.ca.RevokeComponent(IdentityBroker)
	r, err := NewRotator(RotatorOptions{StateDir: e.dir, Component: IdentityAgent, Logger: quiet,
		Now: func() time.Time { return time.Now().Add(30 * 24 * time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	if !r.IsRevoked(broker.Leaf().SerialNumber) {
		t.Fatal("stale CRL not enforced")
	}
}

func TestRemoteRenewal(t *testing.T) {
	e := newEnv(t)
	// Issued 21 days ago with 30d lifetime: past 2/3.
	broker := rotator(t, e.dir, IdentityBroker, IssueOptions{NotBefore: time.Now().Add(-21 * 24 * time.Hour)}, e.ca)
	old := broker.Leaf()
	c := client(broker, IdentityAgent)
	r, err := NewRotator(RotatorOptions{StateDir: e.dir, Component: IdentityBroker, Logger: quiet, Renew: RemoteRenewer(c, e.url)})
	if err != nil {
		t.Fatal(err)
	}
	if !r.NeedsRenewal() {
		t.Fatal("expected renewal to be due")
	}
	renewed, err := r.RenewIfNeeded(context.Background())
	if err != nil || !renewed {
		t.Fatalf("renew: %v %v", renewed, err)
	}
	nl := r.Leaf()
	if nl.SerialNumber.Cmp(old.SerialNumber) == 0 || !nl.NotAfter.After(old.NotAfter) || r.NeedsRenewal() {
		t.Fatal("certificate not renewed")
	}
	if again, _ := r.RenewIfNeeded(context.Background()); again {
		t.Fatal("renewed twice")
	}
	onDisk, _ := ParseCertPEM(mustRead(t, ComponentDir(e.dir, IdentityBroker), CertFile))
	if !onDisk.Equal(nl) {
		t.Fatal("renewed cert not persisted")
	}
	// New connections present the new certificate without restart.
	_, body, err := get(t, client(r, IdentityAgent), e.url+"/agent/v1/health")
	if err != nil || body != "broker "+SerialString(nl.SerialNumber) {
		t.Fatalf("%q %v", body, err)
	}
}

// TestSelfRenewalOverOwnClient: one rotator renews (twice) and fetches the CRL
// using its own mTLS client, as a component does in production.
func TestSelfRenewalOverOwnClient(t *testing.T) {
	e := newEnv(t)
	_, _ = e.ca.IssueToDisk(IdentityBroker, IssueOptions{})
	app, _ := e.ca.Issue(IdentityApp, IssueOptions{})
	_ = e.ca.Revoke(app.Serial)
	_ = os.Remove(CRLPath(e.dir)) // the CRL must come over the network
	r, err := NewRotator(RotatorOptions{StateDir: e.dir, Component: IdentityBroker, Logger: quiet, AgentURL: e.url})
	if err != nil {
		t.Fatal(err)
	}
	appSerial, _ := ParseSerial(app.Serial)
	if !r.IsRevoked(appSerial) {
		t.Fatal("CRL not fetched over own client at construction")
	}
	if err := r.Renew(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := SerialString(r.Leaf().SerialNumber)
	if err := r.Renew(context.Background()); err != nil {
		t.Fatal("second renewal:", err)
	}
	if got := e.lastSerial.Load(); got != first {
		t.Fatalf("second renewal authenticated with %v, want first renewed serial %s", got, first)
	}
	if SerialString(r.Leaf().SerialNumber) == first {
		t.Fatal("second renewal did not change the certificate")
	}
	// An unreachable agent does not prevent construction (CRL fails open).
	if _, err := NewRotator(RotatorOptions{StateDir: e.dir, Component: IdentityBroker, Logger: quiet, AgentURL: "https://127.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}
}

func TestRenewOnlySameIdentity(t *testing.T) {
	e := newEnv(t)
	broker := rotator(t, e.dir, IdentityBroker, IssueOptions{}, e.ca)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := NewCSR(IdentityApp, key)
	_, _, err := RemoteRenewer(client(broker, IdentityAgent), e.url)(context.Background(), csr)
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrForbidden {
		t.Fatalf("cross-identity renewal: %v", err)
	}
	if _, _, err := RemoteRenewer(client(broker, IdentityAgent), e.url)(context.Background(), []byte("junk")); !errors.As(err, &ce) || ce.Code != contracts.ErrInvalid {
		t.Fatalf("junk CSR: %v", err)
	}
	c := client(broker, IdentityAgent)
	resp, err := c.Get(e.url + RenewPath)
	if err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET renew: %v %v", resp, err)
	}
	resp.Body.Close()
	resp, err = c.Post(e.url+RenewPath, "application/json", strings.NewReader("{"))
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad JSON: %v %v", resp, err)
	}
	resp.Body.Close()
}

func TestRenewHandlerWithoutTLS(t *testing.T) {
	ca, _ := newCA(t)
	rec := httptest.NewRecorder()
	RenewHandler(ca, IssueOptions{}).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, RenewPath, strings.NewReader("{}")))
	if rec.Code != http.StatusForbidden {
		t.Fatal(rec.Code)
	}
	rec = httptest.NewRecorder()
	CRLHandler(ca).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, CRLURLPath, nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatal(rec.Code)
	}
}

func TestRemoteCRL(t *testing.T) {
	e := newEnv(t)
	broker := rotator(t, e.dir, IdentityBroker, IssueOptions{}, e.ca)
	app := rotator(t, e.dir, IdentityApp, IssueOptions{}, e.ca)
	_, _ = e.ca.RevokeComponent(IdentityApp)
	_ = os.Remove(CRLPath(e.dir)) // force the remote path
	r, err := NewRotator(RotatorOptions{StateDir: e.dir, Component: IdentityBroker, Logger: quiet, FetchCRL: RemoteCRL(client(broker, IdentityAgent), e.url)})
	if err != nil {
		t.Fatal(err)
	}
	if !r.IsRevoked(app.Leaf().SerialNumber) {
		t.Fatal("remote CRL not applied")
	}
	if _, err := RemoteCRL(client(broker, IdentityAgent), "https://127.0.0.1:1")(context.Background()); err == nil {
		t.Fatal("expected dial error")
	}
}

func TestReloadFromDiskAndTornFiles(t *testing.T) {
	e := newEnv(t)
	app := rotator(t, e.dir, IdentityApp, IssueOptions{}, e.ca)
	c := client(app, IdentityAgent)
	resp, err := c.Get(e.url + "/agent/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	first := resp.TLS.PeerCertificates[0].SerialNumber

	iss, _ := e.ca.IssueToDisk(IdentityAgent, IssueOptions{})
	if err := e.agent.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	resp, err = c.Get(e.url + "/agent/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := SerialString(resp.TLS.PeerCertificates[0].SerialNumber); got != iss.Serial || got == SerialString(first) {
		t.Fatalf("server still presents old cert %s", got)
	}

	// Torn write: a garbage cert keeps the current material.
	cur := e.agent.Certificate()
	_ = os.WriteFile(filepath.Join(ComponentDir(e.dir, IdentityAgent), CertFile), []byte("garbage"), 0o644)
	if err := e.agent.Reload(context.Background()); err == nil {
		t.Fatal("expected reload error")
	}
	if e.agent.Certificate() != cur {
		t.Fatal("certificate replaced after failed reload")
	}
}

func TestNewRotatorErrors(t *testing.T) {
	ca, dir := newCA(t)
	if _, err := NewRotator(RotatorOptions{StateDir: dir, Component: "Bad"}); err == nil {
		t.Fatal("invalid component")
	}
	if _, err := NewRotator(RotatorOptions{StateDir: dir, Component: IdentityApp}); err == nil {
		t.Fatal("missing files")
	}
	// app's cert copied into broker's directory: identity mismatch.
	iss, _ := ca.Issue(IdentityApp, IssueOptions{})
	iss.Component = IdentityBroker
	_ = WriteComponent(dir, iss)
	if _, err := NewRotator(RotatorOptions{StateDir: dir, Component: IdentityBroker}); err == nil {
		t.Fatal("identity mismatch accepted")
	}
	// cert not signed by ca.pem.
	other, _ := newCA(t)
	iss, _ = ca.Issue(IdentityApp, IssueOptions{})
	iss.CAPEM = other.CertPEM()
	_ = WriteComponent(dir, iss)
	if _, err := NewRotator(RotatorOptions{StateDir: dir, Component: IdentityApp}); err == nil {
		t.Fatal("foreign CA accepted")
	}
	iss.CAPEM = []byte("junk")
	_ = WriteComponent(dir, iss)
	if _, err := NewRotator(RotatorOptions{StateDir: dir, Component: IdentityApp}); err == nil {
		t.Fatal("junk CA accepted")
	}
	_ = os.Remove(filepath.Join(ComponentDir(dir, IdentityApp), KeyFile))
	if _, err := NewRotator(RotatorOptions{StateDir: dir, Component: IdentityApp}); err == nil {
		t.Fatal("missing key accepted")
	}
	_ = os.Remove(filepath.Join(ComponentDir(dir, IdentityApp), CAFile))
	_, _ = ca.IssueToDisk(IdentityApp, IssueOptions{})
	_ = os.Remove(filepath.Join(ComponentDir(dir, IdentityApp), CAFile))
	if _, err := NewRotator(RotatorOptions{StateDir: dir, Component: IdentityApp}); err == nil {
		t.Fatal("missing CA accepted")
	}
}

func TestRenewValidation(t *testing.T) {
	ca, dir := newCA(t)
	r := rotator(t, dir, IdentityApp, IssueOptions{}, ca)
	if err := r.Renew(context.Background()); err == nil {
		t.Fatal("renew without RenewFunc")
	}
	if done, err := r.RenewIfNeeded(context.Background()); done || err != nil {
		t.Fatal("no renew func means no renewal")
	}
	other, _ := newCA(t)
	foreignKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cases := map[string]RenewFunc{
		"error": func(context.Context, []byte) ([]byte, []byte, error) { return nil, nil, errors.New("boom") },
		"junk":  func(context.Context, []byte) ([]byte, []byte, error) { return []byte("junk"), nil, nil },
		"wrongkey": func(context.Context, []byte) ([]byte, []byte, error) {
			csr, _ := NewCSR(IdentityApp, foreignKey)
			return LocalRenewer(ca, IssueOptions{})(context.Background(), csr)
		},
		"wrongid": func(_ context.Context, csrPEM []byte) ([]byte, []byte, error) {
			csr, _ := ParseCSR(csrPEM)
			iss, err := ca.SignCSR(csr, IdentityBroker, IssueOptions{})
			return iss.CertPEM, nil, err
		},
		"foreignca": func(ctx context.Context, csrPEM []byte) ([]byte, []byte, error) {
			cert, _, err := LocalRenewer(other, IssueOptions{})(ctx, csrPEM)
			return cert, nil, err
		},
		"junkca": func(ctx context.Context, csrPEM []byte) ([]byte, []byte, error) {
			cert, _, err := LocalRenewer(ca, IssueOptions{})(ctx, csrPEM)
			return cert, []byte("junk"), err
		},
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			rr, err := NewRotator(RotatorOptions{StateDir: dir, Component: IdentityApp, Renew: fn, Logger: quiet})
			if err != nil {
				t.Fatal(err)
			}
			before := rr.Leaf()
			if err := rr.Renew(context.Background()); err == nil {
				t.Fatal("expected error")
			}
			if !rr.Leaf().Equal(before) {
				t.Fatal("certificate changed after failed renewal")
			}
		})
	}
	if _, _, err := LocalRenewer(ca, IssueOptions{})(context.Background(), []byte("junk")); err == nil {
		t.Fatal("junk CSR")
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509CSR(key, "")
	if _, _, err := LocalRenewer(ca, IssueOptions{})(context.Background(), der); err == nil {
		t.Fatal("CSR without identity")
	}
}

func TestRunRenewsInBackground(t *testing.T) {
	ca, dir := newCA(t)
	_, _ = ca.IssueToDisk(IdentityAgent, IssueOptions{NotBefore: time.Now().Add(-25 * 24 * time.Hour)})
	r, err := NewRotator(RotatorOptions{StateDir: dir, Component: IdentityAgent, Logger: quiet, Interval: 10 * time.Millisecond, Renew: LocalRenewer(ca, IssueOptions{})})
	if err != nil {
		t.Fatal(err)
	}
	if r.Component() != IdentityAgent || r.Roots() == nil {
		t.Fatal("accessors")
	}
	old := r.Leaf()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for r.Leaf().Equal(old) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if r.Leaf().Equal(old) {
		t.Fatal("background renewal did not happen")
	}
}

func TestMatrix(t *testing.T) {
	m := AgentMatrix()
	cases := []struct {
		path, id string
		want     bool
	}{
		{"/agent/v1/serial/ports", IdentityBroker, true},
		{"/agent/v1/serial/ports", IdentityApp, false},
		{"/agent/v1/serialx", IdentityBroker, false},
		{"/agent/v1/pty", IdentityBroker, true},
		{"/agent/v1/usb/topology", IdentityApp, true},
		{"/agent/v1/usb/identify", IdentityApp, true},
		{"/agent/v1/usb/other", IdentityApp, false},
		{"/agent/v1/usb/other", IdentityBroker, true},
		{"/agent/v1/events", IdentityApp, true},
		{"/agent/v1/health", IdentityRecovery, true},
		{"/agent/v1/health", IdentityCSDCtl, false},
		{"/agent/v1/network/ifaces", IdentityApp, true},
		{"/agent/v1/network/ifaces", IdentityBroker, false},
		{"/agent/v1/services/dhcp", IdentityApp, true},
		{"/agent/v1/pcap/start", IdentityApp, true},
		{"/agent/v1/system/reboot", IdentityRecovery, true},
		{"/agent/v1/system/reboot", IdentityCSDCtl, true},
		{"/agent/v1/system/reboot", IdentityBroker, false},
		{"/agent/v1/pki/issue", IdentityCSDCtl, true},
		{"/agent/v1/pki/issue", IdentityApp, false},
		{"/agent/v1/pki/renew", IdentityApp, true},
		{"/agent/v1/pki/crl", IdentityRecovery, true},
		{"/agent/v1/usb/../serial", IdentityApp, false},
		{"/other", IdentityApp, false},
	}
	for _, c := range cases {
		if got := m.Allowed(c.path, c.id); got != c.want {
			t.Errorf("%s as %s: got %v", c.path, c.id, got)
		}
	}
	b := BrokerMatrix()
	if !b.Allowed("/broker/v1/sessions/x", IdentityApp) || b.Allowed("/broker/v1/sessions", IdentityBroker) {
		t.Fatal("broker matrix")
	}
	if !(Matrix{{"/", []string{"x"}}}).Allowed("/anything", "x") {
		t.Fatal("root prefix")
	}
}

func TestAuthorizeWithoutTLS(t *testing.T) {
	h := Authorize(BrokerMatrix(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("reached") }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/broker/v1/sessions", nil))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"forbidden"`) {
		t.Fatal(rec.Code, rec.Body.String())
	}
	if _, ok := IdentityFromRequest(httptest.NewRequest(http.MethodGet, "/", nil)); ok {
		t.Fatal("identity without TLS")
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.TLS = &tls.ConnectionState{}
	if _, ok := IdentityFromRequest(req); ok {
		t.Fatal("identity without verified chains")
	}
	if _, ok := IdentityFromContext(context.Background()); ok {
		t.Fatal("identity in empty context")
	}
}

func TestVerifyServerErrors(t *testing.T) {
	ca, dir := newCA(t)
	r := rotator(t, dir, IdentityApp, IssueOptions{}, ca)
	if err := r.verifyServer(nil, IdentityAgent); err == nil {
		t.Fatal("no certs")
	}
	if err := r.verifyServer([][]byte{{1, 2, 3}}, IdentityAgent); err == nil {
		t.Fatal("garbage cert")
	}
	if err := r.checkPeer(&x509.Certificate{SerialNumber: big.NewInt(1)}, nil); err == nil {
		t.Fatal("cert without identity")
	}
}

func x509CSR(key *ecdsa.PrivateKey, cn string) ([]byte, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject(cn)}, key)
	if err != nil {
		return nil, err
	}
	return pemBlock("CERTIFICATE REQUEST", der), nil
}
