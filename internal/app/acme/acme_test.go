package acme

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const domain = "console.example.org"

func baseConfig(t *testing.T, ca *fakeCA) Config {
	return Config{
		DirectoryURL: ca.url("/dir"), Email: "ops@example.org", AcceptTOS: true, Domains: []string{domain},
		StateDir: filepath.Join(t.TempDir(), "acme"), Fallback: staticProvider{selfSigned(t)},
		MinBackoff: 10 * time.Millisecond, MaxBackoff: 40 * time.Millisecond,
	}
}

// httpListen records the listener address so the fake CA can validate http-01.
type httpListen struct {
	mu   sync.Mutex
	addr string
	err  error
}

func (h *httpListen) listen(network, _ string) (net.Listener, error) {
	if h.err != nil {
		return nil, h.err
	}
	ln, err := net.Listen(network, "127.0.0.1:0")
	if err == nil {
		h.mu.Lock()
		h.addr = ln.Addr().String()
		h.mu.Unlock()
	}
	return ln, err
}

func (h *httpListen) validator() func(typ, token, keyAuth string) error {
	return func(typ, token, keyAuth string) error {
		h.mu.Lock()
		addr := h.addr
		h.mu.Unlock()
		resp, err := http.Get("http://" + addr + "/.well-known/acme-challenge/" + token)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if string(b) != keyAuth {
			return fmt.Errorf("got %q want %q", b, keyAuth)
		}
		return nil
	}
}

func TestValidate(t *testing.T) {
	ok := Config{Domains: []string{domain}, AcceptTOS: true, StateDir: "/x", Fallback: staticProvider{}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	mut := map[string]func(c *Config){
		"nodomains": func(c *Config) { c.Domains = nil },
		"baddomain": func(c *Config) { c.Domains = []string{"192.0.2.1"} },
		"tos":       func(c *Config) { c.AcceptTOS = false },
		"wildhttp":  func(c *Config) { c.Domains = []string{"*.example.org"} },
		"hookrel":   func(c *Config) { c.Challenge = ChallengeDNS01; c.DNSHook = "hook.sh" },
		"chal":      func(c *Config) { c.Challenge = "tls-alpn-01" },
		"httpaddr":  func(c *Config) { c.HTTPAddr = "nope" },
		"fraction":  func(c *Config) { c.RenewFraction = 1.5 },
		"statedir":  func(c *Config) { c.StateDir = "" },
		"fallback":  func(c *Config) { c.Fallback = nil },
	}
	for name, f := range mut {
		c := ok
		f(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	c := ok
	c.Challenge, c.Domains, c.DNSHook = ChallengeDNS01, []string{"*.example.org"}, "/usr/local/bin/hook"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.defaults()
	if c.DirectoryURL != LetsEncryptURL {
		t.Fatal("default directory")
	}
	s := ok
	s.Staging = true
	s.defaults()
	if s.DirectoryURL != LetsEncryptStagingURL || s.Challenge != ChallengeHTTP01 {
		t.Fatal("staging default")
	}
	if _, err := New(Config{}); err == nil {
		t.Fatal("New must validate")
	}
	file := filepath.Join(t.TempDir(), "f")
	os.WriteFile(file, nil, 0o644)
	bad := ok
	bad.StateDir = filepath.Join(file, "x")
	if _, err := New(bad); err == nil {
		t.Fatal("want mkdir error")
	}
}

func TestObtainHTTP01(t *testing.T) {
	ca := newFakeCA(t)
	hl := &httpListen{}
	ca.validate = hl.validator()
	cfg := baseConfig(t, ca)
	cfg.HTTPAddr = "192.0.2.10:80"
	cfg.listen = hl.listen
	m, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	fb, _ := m.GetCertificate(nil)
	if fb != cfg.Fallback.(staticProvider).c {
		t.Fatal("fallback not served before first certificate")
	}
	if err := m.Check(context.Background()); err == nil {
		t.Fatal("check must report no certificate")
	}
	if err := m.Obtain(context.Background()); err != nil {
		t.Fatal(err)
	}
	c, _ := m.GetCertificate(nil)
	if c == fb || len(c.Certificate) != 2 {
		t.Fatal("ACME certificate not served")
	}
	st := m.Status()
	if st.UsingFallback || st.NotAfter == nil || st.Issuer != "Fake ACME CA" {
		t.Fatalf("status = %+v", st)
	}
	if err := m.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{m.keyPath(), m.accountPath()} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", p, err, fi)
		}
	}
	// Persisted: a new manager serves the stored certificate; second obtain reuses the account.
	m2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if c2, _ := m2.GetCertificate(nil); c2 == fb {
		t.Fatal("persisted certificate not loaded")
	}
	if err := m2.Obtain(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Challenge tokens are cleared after the order.
	if len(m2.tokens) != 0 {
		t.Fatal("tokens not cleared")
	}
	// Corrupt account key.
	os.WriteFile(m.accountPath(), []byte("junk"), 0o600)
	if err := m.Obtain(context.Background()); err == nil {
		t.Fatal("want account key error")
	}
	os.WriteFile(m.accountPath(), []byte("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"), 0o600)
	if err := m.Obtain(context.Background()); err == nil {
		t.Fatal("want account key parse error")
	}
}

func TestHTTPHandler(t *testing.T) {
	ca := newFakeCA(t)
	m, _ := New(baseConfig(t, ca))
	m.tokens["abc"] = "abc.thumb"
	h := m.HTTPHandler()
	for path, want := range map[string]int{
		"/.well-known/acme-challenge/abc": 200, "/.well-known/acme-challenge/x": 404, "/other": 404,
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != want {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/.well-known/acme-challenge/abc", nil))
	if rec.Code != 404 {
		t.Fatal("POST accepted")
	}
}

func TestObtainDNS01Hook(t *testing.T) {
	ca := newFakeCA(t)
	var mu sync.Mutex
	txt := map[string]string{}
	var cleaned []string
	ca.validate = func(typ, token, keyAuth string) error {
		if typ != "dns-01" {
			return errors.New("wrong type")
		}
		sum := sha256.Sum256([]byte(keyAuth))
		mu.Lock()
		defer mu.Unlock()
		if txt["_acme-challenge."+domain] != base64.RawURLEncoding.EncodeToString(sum[:]) {
			return errors.New("TXT mismatch")
		}
		return nil
	}
	cfg := baseConfig(t, ca)
	cfg.Challenge, cfg.DNSHook, cfg.DNSPropagation = ChallengeDNS01, "/usr/local/lib/csd/dns-hook", time.Millisecond
	cfg.runHook = func(_ context.Context, path string, args ...string) error {
		mu.Lock()
		defer mu.Unlock()
		if path != cfg.DNSHook {
			return errors.New("wrong hook")
		}
		switch args[0] {
		case "present":
			txt[args[2]] = args[3]
		case "cleanup":
			cleaned = append(cleaned, args[2])
		}
		return nil
	}
	m, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Obtain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(cleaned) != 1 {
		t.Fatalf("cleanup = %v", cleaned)
	}
	// Hook failure.
	m.cfg.runHook = func(context.Context, string, ...string) error { return errors.New("dns api down") }
	if err := m.Obtain(context.Background()); err == nil || !strings.Contains(err.Error(), "dns api down") {
		t.Fatalf("err = %v", err)
	}
}

func TestObtainDNS01Manual(t *testing.T) {
	ca := newFakeCA(t)
	cfg := baseConfig(t, ca)
	cfg.Challenge = ChallengeDNS01
	var events []Event
	var mu sync.Mutex
	cfg.OnEvent = func(e Event) { mu.Lock(); events = append(events, e); mu.Unlock() }
	m, _ := New(cfg)
	if err := m.ConfirmDNS(); err == nil {
		t.Fatal("confirm without pending records")
	}
	done := make(chan error, 1)
	go func() { done <- m.Obtain(context.Background()) }()
	deadline := time.Now().Add(5 * time.Second)
	for len(m.Status().PendingDNS) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no pending DNS records")
		}
		time.Sleep(time.Millisecond)
	}
	rec := m.Status().PendingDNS[0]
	if rec.Name != "_acme-challenge."+domain || rec.Value == "" {
		t.Fatalf("record = %+v", rec)
	}
	if err := m.ConfirmDNS(); err != nil {
		t.Fatal(err)
	}
	m.ConfirmDNS() // second confirm does not block
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(m.Status().PendingDNS) != 0 {
		t.Fatal("pending not cleared")
	}
	// Manual timeout.
	m.cfg.ManualDNSWait = 10 * time.Millisecond
	if err := m.Obtain(context.Background()); err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Fatalf("err = %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) == 0 || events[0].Type != "acme.dns_pending" {
		t.Fatalf("events = %+v", events)
	}
}

func TestObtainFailures(t *testing.T) {
	ca := newFakeCA(t)
	hl := &httpListen{}
	cfg := baseConfig(t, ca)
	cfg.HTTPAddr = "192.0.2.10:80"
	cfg.listen = hl.listen
	m, _ := New(cfg)
	ctx := context.Background()
	// Challenge validation fails.
	ca.validate = func(string, string, string) error { return errors.New("connection refused") }
	if err := m.Obtain(ctx); err == nil || !strings.Contains(err.Error(), "validate") {
		t.Fatalf("err = %v", err)
	}
	// Order rejected.
	ca.validate = nil
	ca.failOrder = true
	if err := m.Obtain(ctx); err == nil || !strings.Contains(err.Error(), "new order") {
		t.Fatalf("err = %v", err)
	}
	ca.failOrder = false
	// Issued certificate for the wrong name.
	ca.wrongName = true
	if err := m.Obtain(ctx); err == nil || !strings.Contains(err.Error(), "cover") {
		t.Fatalf("err = %v", err)
	}
	ca.wrongName = false
	// Listener error.
	hl.err = errors.New("address in use")
	if err := m.Obtain(ctx); err == nil || !strings.Contains(err.Error(), "listener") {
		t.Fatalf("err = %v", err)
	}
	// CA offers no dns-01... (fake offers both): unknown CA URL instead.
	m.cfg.DirectoryURL = "http://127.0.0.1:1/dir"
	if err := m.Obtain(ctx); err == nil {
		t.Fatal("want register error")
	}
	// install edge cases.
	if err := m.install(nil, nil); err == nil {
		t.Fatal("empty chain")
	}
	if err := m.install([][]byte{[]byte("junk")}, nil); err == nil {
		t.Fatal("bad der")
	}
}

func TestRunRenewsAndFallsBack(t *testing.T) {
	ca := newFakeCA(t)
	ca.lifetime = 300 * time.Millisecond
	var mu sync.Mutex
	var evs []string
	cfg := baseConfig(t, ca)
	cfg.FallbackAfter = 2
	cfg.OnEvent = func(e Event) { mu.Lock(); evs = append(evs, e.Type); mu.Unlock() }
	hl := &httpListen{}
	ca.validate = hl.validator()
	cfg.HTTPAddr = "192.0.2.10:80"
	cfg.listen = hl.listen
	synced := false
	var smu sync.Mutex
	cfg.TimeSynced = func() bool { smu.Lock(); defer smu.Unlock(); return synced }
	m, _ := New(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()
	time.Sleep(30 * time.Millisecond)
	if ca.finalizedCount() != 0 {
		t.Fatal("renewed while clock unsynced")
	}
	smu.Lock()
	synced = true
	smu.Unlock()
	waitFor(t, func() bool { return ca.finalizedCount() >= 2 }) // initial + renewal at 2/3 lifetime
	if st := m.Status(); st.NextRenewal == nil {
		t.Fatal("no next renewal")
	}
	// Make renewals fail: after FallbackAfter failures a fallback event is emitted, and once the
	// certificate expires the fallback is served.
	ca.mu.Lock()
	ca.failOrder = true
	ca.mu.Unlock()
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return contains(evs, "acme.fallback") })
	waitFor(t, func() bool { return m.Status().UsingFallback })
	if c, _ := m.GetCertificate(nil); c != cfg.Fallback.(staticProvider).c {
		t.Fatal("fallback not served after expiry")
	}
	if err := m.Check(ctx); err == nil {
		t.Fatal("check must fail on fallback")
	}
	// Recovery.
	ca.mu.Lock()
	ca.failOrder = false
	ca.lifetime = time.Hour
	ca.mu.Unlock()
	m.RenewNow()
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return contains(evs, "acme.recovered") })
	if err := m.Check(ctx); err != nil {
		t.Fatal(err)
	}
	m.RenewNow()
	m.RenewNow() // non-blocking
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v", err)
	}
}

func TestCheckFailingWhileValid(t *testing.T) {
	ca := newFakeCA(t)
	ca.validate = nil
	cfg := baseConfig(t, ca)
	cfg.Challenge = ChallengeDNS01
	cfg.DNSHook = "/hook"
	cfg.DNSPropagation = time.Millisecond
	cfg.runHook = func(context.Context, string, ...string) error { return nil }
	m, _ := New(cfg)
	if err := m.Obtain(context.Background()); err != nil {
		t.Fatal(err)
	}
	m.failures, m.lastErr = 5, "x"
	if err := m.Check(context.Background()); err == nil {
		t.Fatal("check must report failing renewals")
	}
	if m.backoff(1) != cfg.MinBackoff || m.backoff(30) != cfg.MaxBackoff {
		t.Fatal("backoff bounds")
	}
	// attempt with a cancelled context does not count as failure.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m.failures = 0
	m.attempt(ctx)
	if m.failures != 0 {
		t.Fatal("cancelled attempt counted")
	}
	if err := sleepCtx(ctx, time.Hour); err == nil {
		t.Fatal("sleepCtx ignores ctx")
	}
	if err := sleepCtx(context.Background(), time.Millisecond); err != nil {
		t.Fatal(err)
	}
	// Run returns when ctx is done while unsynced.
	m.cfg.TimeSynced = func() bool { return false }
	m.leaf = nil
	if err := m.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestExecHook(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "ok.sh")
	os.WriteFile(ok, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	bad := filepath.Join(dir, "bad.sh")
	os.WriteFile(bad, []byte("#!/bin/sh\necho "+strings.Repeat("x", 600)+"\nexit 3\n"), 0o755)
	if err := execHook(context.Background(), ok, "present", "a", "b", "c"); err != nil {
		t.Fatal(err)
	}
	if err := execHook(context.Background(), bad, "present", "a", "b", "c"); err == nil || len(err.Error()) > 700 {
		t.Fatalf("err = %v", err)
	}
}

func TestWriteAtomicError(t *testing.T) {
	if err := writeAtomic(filepath.Join(t.TempDir(), "missing", "x"), nil, 0o600); err == nil {
		t.Fatal("want error")
	}
}

func (f *fakeCA) finalizedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.finalized
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
