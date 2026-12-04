package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/coder/websocket"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/api/apitest"
	"github.com/perrosenlind/consoleserver/internal/app/mcp"
	"github.com/perrosenlind/consoleserver/internal/app/webui"
	"github.com/perrosenlind/consoleserver/internal/app/ws"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestParseListen(t *testing.T) {
	cases := []struct {
		in   string
		want Listener
		ok   bool
	}{
		{"192.0.2.10:443", Listener{Service: "web", Address: "192.0.2.10:443", TLS: TLSSelfSigned}, true},
		{"127.0.0.1:8080,tls=plain", Listener{Service: "web", Address: "127.0.0.1:8080", TLS: TLSPlain}, true},
		{"192.0.2.10:443, tls=uploaded, cert=/c.pem, key=/k.pem, service=api", Listener{Service: "api", Address: "192.0.2.10:443", TLS: TLSUploaded, CertFile: "/c.pem", KeyFile: "/k.pem"}, true},
		{"192.0.2.10:443,tls", Listener{}, false},
		{"192.0.2.10:443,color=red", Listener{}, false},
	}
	for _, c := range cases {
		got, err := ParseListen(c.in)
		if (err == nil) != c.ok || (c.ok && got != c.want) {
			t.Errorf("%q: %+v %v", c.in, got, err)
		}
	}
}

func TestValidateListeners(t *testing.T) {
	ss := func(a string) Listener { return Listener{Address: a, TLS: TLSSelfSigned} }
	cases := []struct {
		name     string
		ls       []Listener
		wildcard bool
		errSub   string
	}{
		{"none", nil, false, "no listeners"},
		{"mgmt ip", []Listener{ss("192.0.2.10:443")}, false, ""},
		{"ipv6", []Listener{ss("[2001:db8::1]:443")}, false, ""},
		{"hostname", []Listener{ss("csd.example:443")}, false, ""},
		{"no port", []Listener{ss("192.0.2.10")}, false, "host:port"},
		{"bad port", []Listener{ss("192.0.2.10:99999")}, false, "invalid port"},
		{"0.0.0.0 refused", []Listener{ss("0.0.0.0:443")}, false, "all interfaces"},
		{":: refused", []Listener{ss("[::]:443")}, false, "all interfaces"},
		{"empty host refused", []Listener{ss(":443")}, false, "all interfaces"},
		{"0.0.0.0 allowed", []Listener{ss("0.0.0.0:443")}, true, ""},
		{"bad host", []Listener{ss("a b:443")}, false, "invalid host"},
		{"plain loopback", []Listener{{Address: "127.0.0.1:8080", TLS: TLSPlain}}, false, ""},
		{"plain localhost", []Listener{{Address: "localhost:8080", TLS: TLSPlain}}, false, ""},
		{"plain ::1", []Listener{{Address: "[::1]:8080", TLS: TLSPlain}}, false, ""},
		{"plain public", []Listener{{Address: "192.0.2.10:80", TLS: TLSPlain}}, false, "loopback"},
		{"plain wildcard", []Listener{{Address: "0.0.0.0:80", TLS: TLSPlain}}, true, "loopback"},
		{"uploaded ok", []Listener{{Address: "192.0.2.10:443", TLS: TLSUploaded, CertFile: "c", KeyFile: "k"}}, false, ""},
		{"uploaded missing", []Listener{{Address: "192.0.2.10:443", TLS: TLSUploaded}}, false, "cert and key"},
		{"acme", []Listener{{Address: "192.0.2.10:443", TLS: TLSACME}}, false, ""},
		{"allow_any per listener", []Listener{{Address: "0.0.0.0:443", TLS: TLSSelfSigned, AllowAny: true}}, false, ""},
		{"service api", []Listener{{Address: "192.0.2.10:443", TLS: TLSSelfSigned, Service: ServiceAPI}}, false, ""},
		{"service bad", []Listener{{Address: "192.0.2.10:443", TLS: TLSSelfSigned, Service: "ftp"}}, false, "unknown service"},
		{"unknown tls", []Listener{{Address: "192.0.2.10:443", TLS: "rot13"}}, false, "unknown tls"},
		{"duplicate", []Listener{ss("192.0.2.10:443"), ss("192.0.2.10:443")}, false, "twice"},
	}
	for _, c := range cases {
		err := ValidateListeners(c.ls, c.wildcard)
		if c.errSub == "" && err != nil || c.errSub != "" && (err == nil || !strings.Contains(err.Error(), c.errSub)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestHostPredicates(t *testing.T) {
	for h, want := range map[string]bool{"": true, "*": true, "0.0.0.0": true, "::": true, "127.0.0.1": false, "host": false} {
		if IsWildcard(h) != want {
			t.Errorf("IsWildcard(%q)", h)
		}
	}
	for h, want := range map[string]bool{"localhost": true, "127.0.0.2": true, "::1": true, "192.0.2.1": false, "csd": false} {
		if IsLoopback(h) != want {
			t.Errorf("IsLoopback(%q)", h)
		}
	}
	if (Listener{Address: "192.0.2.1:1"}).Host() != "192.0.2.1" {
		t.Fatal("Host")
	}
}

func leafOf(t *testing.T, path string) *x509.Certificate {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSelfSigned(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	s := &SelfSigned{Dir: dir, Hosts: []string{"192.0.2.10", "csd.example", "localhost", "2001:db8::1"}}
	gen, err := s.Load()
	if err != nil || !gen {
		t.Fatal(gen, err)
	}
	st, _ := os.Stat(s.KeyPath())
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", st.Mode())
	}
	leaf := leafOf(t, s.CertPath())
	if !covers(leaf, s.Hosts) || leaf.Subject.CommonName != "csd.example" {
		t.Fatalf("SANs %v %v", leaf.IPAddresses, leaf.DNSNames)
	}
	if c, err := s.GetCertificate(nil); err != nil || c == nil {
		t.Fatal(err)
	}

	// persisted: a second load reuses it
	s2 := &SelfSigned{Dir: dir, Hosts: []string{"192.0.2.10"}}
	if gen, err := s2.Load(); err != nil || gen {
		t.Fatal("regenerated needlessly", err)
	}
	// new host -> regenerate
	s3 := &SelfSigned{Dir: dir, Hosts: []string{"198.51.100.7"}}
	if gen, _ := s3.Load(); !gen {
		t.Fatal("not regenerated for new SAN")
	}
	// near expiry -> regenerate
	s4 := &SelfSigned{Dir: dir, Hosts: []string{"198.51.100.7"}, now: func() time.Time { return time.Now().Add(820 * 24 * time.Hour) }}
	if gen, _ := s4.Load(); !gen {
		t.Fatal("not renewed near expiry")
	}
	// corrupt files -> regenerate
	_ = os.WriteFile(s.CertPath(), []byte("junk"), 0o644)
	if gen, _ := (&SelfSigned{Dir: dir}).Load(); !gen {
		t.Fatal("corrupt cert not replaced")
	}
	// unloaded provider errors
	if _, err := (&SelfSigned{}).GetCertificate(nil); err == nil {
		t.Fatal("nil cert")
	}
	// unwritable dir
	f := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(f, nil, 0o600)
	if _, err := (&SelfSigned{Dir: filepath.Join(f, "sub")}).Load(); err == nil {
		t.Fatal("expected error")
	}
	if (&SelfSigned{}).usable(tls.Certificate{}) {
		t.Fatal("empty cert usable")
	}
	if (&SelfSigned{}).usable(tls.Certificate{Certificate: [][]byte{{1, 2}}}) {
		t.Fatal("garbage cert usable")
	}
}

func TestSANHosts(t *testing.T) {
	h := SANHosts([]Listener{{Address: "192.0.2.10:443"}, {Address: "csd.example:443"}, {Address: "[2001:db8::1]:443"}})
	for _, want := range []string{"192.0.2.10", "csd.example", "2001:db8::1", "localhost"} {
		found := false
		for _, x := range h {
			found = found || x == want
		}
		if !found {
			t.Errorf("missing %s in %v", want, h)
		}
	}
	w := SANHosts([]Listener{{Address: "0.0.0.0:443"}})
	found := false
	for _, x := range w {
		found = found || x == "127.0.0.1"
	}
	if !found {
		t.Errorf("wildcard did not include interface addresses: %v", w)
	}
}

func TestUploaded(t *testing.T) {
	dir := t.TempDir()
	gen := &SelfSigned{Dir: dir, Hosts: []string{"192.0.2.10"}}
	if _, err := gen.Load(); err != nil {
		t.Fatal(err)
	}
	u := &Uploaded{CertFile: gen.CertPath(), KeyFile: gen.KeyPath(), CheckInterval: time.Nanosecond}
	if _, err := (&Uploaded{CertFile: "/nope", KeyFile: "/nope"}).GetCertificate(nil); err == nil {
		t.Fatal("unloaded")
	}
	if err := u.Load(); err != nil {
		t.Fatal(err)
	}
	first, _ := u.GetCertificate(nil)
	// rotate files -> reloaded
	gen2 := &SelfSigned{Dir: dir, Hosts: []string{"198.51.100.1"}}
	_, _ = gen2.Load()
	future := time.Now().Add(time.Minute)
	_ = os.Chtimes(gen.CertPath(), future, future)
	_ = os.Chtimes(gen.KeyPath(), future, future)
	second, _ := u.GetCertificate(nil)
	if first == second {
		t.Fatal("not reloaded")
	}
	// broken replacement keeps serving the old cert
	_ = os.WriteFile(gen.CertPath(), []byte("junk"), 0o644)
	later := future.Add(time.Minute)
	_ = os.Chtimes(gen.CertPath(), later, later)
	if c, err := u.GetCertificate(nil); err != nil || c != second {
		t.Fatal("lost cert on bad reload")
	}
	for _, bad := range []*Uploaded{{CertFile: "/nope", KeyFile: gen.KeyPath()}, {CertFile: gen.KeyPath(), KeyFile: "/nope"}, {CertFile: gen.CertPath(), KeyFile: gen.KeyPath()}} {
		if bad.Load() == nil {
			t.Fatalf("bad pair loaded: %+v", bad)
		}
	}
}

// fullHandler builds the real component set: also proves the mux patterns
// do not conflict.
func fullHandler(t *testing.T) (http.Handler, *apitest.FakeBroker) {
	fb := apitest.NewFakeBroker()
	a := api.New(api.Deps{Broker: fb})
	m := mcp.NewServer(mcp.Options{})
	d := a.Deps()
	if err := m.Register(mcp.Core(mcp.CoreDeps{Broker: fb, Adapters: d.Adapters, Devices: d.Devices, Bookmarks: d.Bookmarks})); err != nil {
		t.Fatal(err)
	}
	ui := webui.NewFS(fstest.MapFS{"index.html": {Data: []byte("<html>spa</html>")}})
	return NewHandler(Handlers{API: a, Stream: ws.New(fb, ws.Options{}), MCP: m, WebUI: ui}, nil), fb
}

func TestHandlerRouting(t *testing.T) {
	h, fb := fullHandler(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	sid := fb.AddSession(contracts.KindShell, "local")
	cases := []struct {
		method, path, body string
		status             int
		contains           string
	}{
		{"GET", "/healthz", "", 200, `"ok"`},
		{"GET", "/api/v1/sessions", "", 200, sid},
		{"GET", "/api/v1/nope", "", 404, "not_found"},
		{"POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, 200, `"result"`},
		{"GET", "/", "", 200, "spa"},
		{"GET", "/sessions/x", "", 200, "spa"},
		{"GET", "/api/v1/sessions/" + sid + "/stream", "", 426, ""}, // not an upgrade
	}
	for _, c := range cases {
		req, _ := http.NewRequest(c.method, srv.URL+c.path, strings.NewReader(c.body))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != c.status || !strings.Contains(string(b), c.contains) {
			t.Errorf("%s %s: %d %s", c.method, c.path, res.StatusCode, b)
		}
		if res.Header.Get("Content-Security-Policy") != CSP || res.Header.Get("X-Frame-Options") != "DENY" || res.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: missing security headers", c.path)
		}
		if res.Header.Get("Strict-Transport-Security") != "" {
			t.Errorf("HSTS on plain HTTP")
		}
	}
	// WS through the full stack
	c, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http")+"/api/v1/sessions/"+sid+"/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, msg, err := c.Read(context.Background())
	if err != nil || !strings.Contains(string(msg), `"hello"`) {
		t.Fatalf("%s %v", msg, err)
	}
	c.CloseNow()
}

func TestRecoverer(t *testing.T) {
	h := recoverer(slog.Default(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 500 {
		t.Fatal(w.Code)
	}
	defer func() {
		if recover() != http.ErrAbortHandler {
			t.Fatal("ErrAbortHandler swallowed")
		}
	}()
	recoverer(slog.Default(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
}

func TestServerTLSAndPlainLifecycle(t *testing.T) {
	h, fb := fullHandler(t)
	sid := fb.AddSession(contracts.KindShell, "local")
	state := t.TempDir()
	s, err := New(Config{StateDir: state, ShutdownTimeout: 2 * time.Second, Listeners: []Listener{
		{Address: "127.0.0.1:0", TLS: TLSSelfSigned},
		{Address: "localhost:0", TLS: TLSPlain},
	}}, h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(state, "app", "tls", "cert.pem")); err != nil {
		t.Fatal("self-signed cert not persisted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	var addrs []net.Addr
	deadline := time.Now().Add(3 * time.Second)
	for len(addrs) < 2 && time.Now().Before(deadline) {
		addrs = s.Addrs()
		time.Sleep(10 * time.Millisecond)
	}
	if len(addrs) != 2 {
		t.Fatal("not started")
	}
	tlsClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	res, err := tlsClient.Get("https://" + addrs[0].String() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Strict-Transport-Security") == "" || res.TLS == nil {
		t.Fatalf("tls: %d %v", res.StatusCode, res.Header)
	}
	if got := res.TLS.PeerCertificates[0]; !covers(got, []string{"127.0.0.1", "localhost"}) {
		t.Fatalf("SANs %v", got.IPAddresses)
	}
	res, err = http.Get("http://" + addrs[1].String() + "/healthz")
	if err != nil || res.StatusCode != 200 {
		t.Fatal(err)
	}
	res.Body.Close()
	if err := s.Start(ctx); err == nil {
		t.Fatal("double start")
	}

	// a WebSocket attachment is terminated by graceful shutdown
	c, _, err := websocket.Dial(context.Background(), "ws://"+addrs[1].String()+"/api/v1/sessions/"+sid+"/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if _, _, err := c.Read(context.Background()); err != nil { // hello
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown hung")
	}
	rctx, rcancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer rcancel()
	if _, _, err := c.Read(rctx); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ws not closed by shutdown: %v", err)
	}
}

func TestServerConfigErrors(t *testing.T) {
	h := http.NotFoundHandler()
	if _, err := New(Config{Listeners: []Listener{{Address: "0.0.0.0:0", TLS: TLSPlain}}}, h); err == nil {
		t.Fatal("wildcard plain accepted")
	}
	if _, err := New(Config{Listeners: []Listener{{Address: "127.0.0.1:0", TLS: TLSSelfSigned}}}, h); err == nil {
		t.Fatal("self-signed without state dir")
	}
	if _, err := New(Config{Listeners: []Listener{{Address: "127.0.0.1:0", TLS: TLSACME}}}, h); err == nil || !strings.Contains(err.Error(), "ACME") {
		t.Fatal("acme without provider", err)
	}
	if _, err := New(Config{Listeners: []Listener{{Address: "127.0.0.1:0", TLS: TLSUploaded, CertFile: "/nope", KeyFile: "/nope"}}}, h); err == nil {
		t.Fatal("missing uploaded files")
	}
	f := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(f, nil, 0o600)
	if _, err := New(Config{StateDir: f, Listeners: []Listener{{Address: "127.0.0.1:0", TLS: TLSSelfSigned}}}, h); err == nil {
		t.Fatal("bad state dir")
	}
	// explicit provider + uploaded success path
	dir := t.TempDir()
	ss := &SelfSigned{Dir: dir, Hosts: []string{"127.0.0.1"}}
	_, _ = ss.Load()
	s, err := New(Config{Listeners: []Listener{
		{Address: "127.0.0.1:0", TLS: TLSUploaded, CertFile: ss.CertPath(), KeyFile: ss.KeyPath()},
		{Address: "127.0.0.2:0", TLS: TLSSelfSigned},
	}, Providers: map[string]TLSProvider{"127.0.0.2:0": ss}}, h)
	if err != nil {
		t.Fatal(err)
	}
	_ = s

	// bind failure is all-or-nothing
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	free, _ := net.Listen("tcp", "127.0.0.1:0")
	freeAddr := free.Addr().String()
	free.Close()
	s, err = New(Config{Listeners: []Listener{{Address: freeAddr, TLS: TLSPlain}, {Address: busy.Addr().String(), TLS: TLSPlain}}}, h)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Run(context.Background()); err == nil {
		t.Fatal("bind on busy port succeeded")
	}
	ln, err := net.Listen("tcp", freeAddr)
	if err != nil {
		t.Fatalf("first listener leaked after failed start: %v", err)
	}
	ln.Close()
	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestCACertRouteAndLocalCA(t *testing.T) {
	dir := t.TempDir()
	s := &SelfSigned{Dir: dir, Hosts: []string{"192.168.1.20", "csd.local", "localhost"}}
	if _, err := s.Load(); err != nil {
		t.Fatal(err)
	}
	caPEM := s.CACertPEM()
	if caPEM == nil {
		t.Fatal("no CA")
	}
	// the leaf verifies against the CA for its names (name constraints allow them)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	leaf, err := x509.ParseCertificate(s.cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"csd.local", "localhost", "192.168.1.20"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: name}); err != nil {
			t.Fatalf("verify %s: %v", name, err)
		}
	}
	// the CA survives leaf regeneration for a new address
	s2 := &SelfSigned{Dir: dir, Hosts: []string{"10.1.2.3"}}
	if gen, err := s2.Load(); err != nil || !gen {
		t.Fatalf("regen %v %v", gen, err)
	}
	if string(s2.CACertPEM()) != string(caPEM) {
		t.Fatal("CA changed on leaf regeneration")
	}
	// a public IP is outside the CA's name constraints
	s3 := &SelfSigned{Dir: dir, Hosts: []string{"203.0.113.9"}}
	if _, err := s3.Load(); err != nil {
		t.Fatal(err)
	}
	l3, _ := x509.ParseCertificate(s3.cert.Certificate[0])
	if _, err := l3.Verify(x509.VerifyOptions{Roots: pool, DNSName: "203.0.113.9"}); err == nil {
		t.Fatal("public IP must violate the name constraints")
	}
	// a leaf not issued by the CA is replaced
	if (&SelfSigned{Dir: t.TempDir(), ca: s.ca}).usable(*s3.cert) != true {
		// s3 is issued by s.ca, so usable apart from hosts (none required)
		t.Fatal("issued leaf should be usable")
	}
	other := &SelfSigned{Dir: t.TempDir()}
	if _, err := other.Load(); err != nil {
		t.Fatal(err)
	}
	if (&SelfSigned{ca: s.ca}).usable(*other.cert) {
		t.Fatal("leaf from a different CA must not be usable")
	}
	// corrupt / mismatched CA files are replaced
	if err := os.WriteFile(filepath.Join(dir, "ca-key.pem"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readCA(s.CAPath(), s.CAKeyPath()); err == nil {
		t.Fatal("corrupt CA key accepted")
	}
	if _, _, err := readCA(filepath.Join(dir, "none"), s.CAKeyPath()); err == nil {
		t.Fatal("missing CA accepted")
	}
	if _, _, err := readCA(s.CAPath(), other.CAKeyPath()); err == nil {
		t.Fatal("mismatched CA key accepted")
	}
	if (&SelfSigned{}).CACertPEM() != nil {
		t.Fatal("CA before Load")
	}

	// GET /csd-ca.pem
	h := NewHandler(Handlers{CACertFile: s.CAPath()}, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", CAPath, nil))
	if w.Code != 200 || w.Body.String() != string(caPEM) {
		t.Fatalf("ca route %d", w.Code)
	}
	h = NewHandler(Handlers{CACertFile: filepath.Join(dir, "missing.pem")}, nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", CAPath, nil))
	if w.Code != 404 {
		t.Fatalf("missing ca %d", w.Code)
	}
}
