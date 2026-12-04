package updatewire

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/acme"
	"github.com/perrosenlind/consoleserver/internal/app/server"
	"github.com/perrosenlind/consoleserver/internal/app/settingsapi"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// fakeSettings is a SettingsGetter over JSON values.
type fakeSettings struct {
	vals map[string]any
	err  error
}

func (f fakeSettings) Get(_ context.Context, key string, out any) error {
	if f.err != nil {
		return f.err
	}
	v, ok := f.vals[key]
	if !ok {
		return &contracts.Error{Code: contracts.ErrNotFound, Message: "setting " + key + " not found"}
	}
	b, _ := json.Marshal(v)
	return json.Unmarshal(b, out)
}

func acmeSettings(a settingsapi.ACME) fakeSettings {
	return fakeSettings{vals: map[string]any{settingsapi.KeyACME: a}}
}

type staticProvider struct{ c *tls.Certificate }

func (s staticProvider) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return s.c, nil
}

func TestNewACMEDisabled(t *testing.T) {
	cases := map[string]ACMEDeps{
		"no settings store": {StateDir: t.TempDir()},
		"not configured":    {StateDir: t.TempDir(), Settings: fakeSettings{}},
		"disabled": {StateDir: t.TempDir(), Settings: acmeSettings(settingsapi.ACME{DirectoryURL: "https://acme.example.net/dir",
			Domains: []string{"csd.example.net"}, Challenge: "http-01"})},
	}
	for name, d := range cases {
		m, f, err := NewACME(d)
		if err != nil || m != nil || f == nil || f("192.0.2.10:443") != nil {
			t.Fatalf("%s: %v %v", name, m, err)
		}
		if _, err := os.Stat(filepath.Join(d.StateDir, "acme")); !os.IsNotExist(err) {
			t.Fatalf("%s: nothing may be created", name)
		}
	}
}

func TestNewACMEErrors(t *testing.T) {
	on := settingsapi.ACME{Enabled: true, DirectoryURL: "https://acme.example.net/dir", Domains: []string{"csd.example.net"}, Challenge: "http-01"}
	if _, _, err := NewACME(ACMEDeps{Settings: acmeSettings(on)}); err == nil {
		t.Fatal("StateDir required")
	}
	if _, _, err := NewACME(ACMEDeps{StateDir: t.TempDir(), Settings: fakeSettings{err: errors.New("db closed")}}); err == nil {
		t.Fatal("settings error must surface")
	}
	bad := on
	bad.Domains = nil
	if _, f, err := NewACME(ACMEDeps{StateDir: t.TempDir(), Settings: acmeSettings(bad)}); err == nil || f("x") != nil {
		t.Fatal("no domains", err)
	}
	bad = on
	bad.Challenge = "tls-alpn-01"
	if _, _, err := NewACME(ACMEDeps{StateDir: t.TempDir(), Settings: acmeSettings(bad)}); code(err) != contracts.ErrInvalid {
		t.Fatal("unknown challenge", err)
	}
	// State dir is a file: the fallback certificate cannot be written.
	f := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(f, nil, 0o600)
	if _, _, err := NewACME(ACMEDeps{StateDir: f, Settings: acmeSettings(on)}); err == nil {
		t.Fatal("unwritable state dir")
	}
	// With an explicit fallback, acme.New itself fails on the unwritable dir.
	if _, _, err := NewACME(ACMEDeps{StateDir: f, Settings: acmeSettings(on), Fallback: staticProvider{}}); err == nil {
		t.Fatal("unwritable state dir (acme.New)")
	}
}

func TestNewACMEEnabledSelfSignedFallback(t *testing.T) {
	dir := t.TempDir()
	on := settingsapi.ACME{Enabled: true, DirectoryURL: "https://acme.example.net/dir", Email: "ops@example.net",
		Domains: []string{"CSD.Example.NET"}, Challenge: "http-01"}
	m, factory, err := NewACME(ACMEDeps{StateDir: dir, Settings: acmeSettings(on)})
	if err != nil || m == nil {
		t.Fatal(err)
	}
	if p := factory("192.0.2.10:443"); p != server.TLSProvider(m) {
		t.Fatal("factory must return the manager")
	}
	st := m.Status()
	if st.Domains[0] != "csd.example.net" || st.Challenge != acme.ChallengeHTTP01 || st.DirectoryURL != on.DirectoryURL || !st.UsingFallback {
		t.Fatal(st)
	}
	if fi, err := os.Stat(filepath.Join(dir, "acme")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatal(fi, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "acme", "fallback", "cert.pem")); err != nil {
		t.Fatal("fallback cert", err)
	}
	c, err := m.GetCertificate(&tls.ClientHelloInfo{ServerName: "csd.example.net"})
	if err != nil || c == nil {
		t.Fatal("fallback served", err)
	}
}

func TestNewACMEExplicitFallbackAndHosts(t *testing.T) {
	want := &tls.Certificate{}
	on := settingsapi.ACME{Enabled: true, DirectoryURL: "https://acme.example.net/dir", Domains: []string{"csd.example.net"}, Challenge: "http-01"}
	m, _, err := NewACME(ACMEDeps{StateDir: t.TempDir(), Settings: acmeSettings(on), Fallback: staticProvider{want}})
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := m.GetCertificate(&tls.ClientHelloInfo{}); c != want {
		t.Fatal("explicit fallback")
	}
	dir := t.TempDir()
	if _, _, err := NewACME(ACMEDeps{StateDir: dir, Settings: acmeSettings(on),
		FallbackHosts: []string{"192.0.2.10", "csd.example.net"}}); err != nil {
		t.Fatal(err)
	}
}

func TestACMEConfigMapping(t *testing.T) {
	d := ACMEDeps{StateDir: "/var/lib/csd", HTTPAddr: "192.0.2.10:80", DNSHook: "/usr/local/sbin/dns-hook"}
	cfg, err := ACMEConfig(settingsapi.ACME{Enabled: true, DirectoryURL: "https://acme.example.net/dir",
		Domains: []string{" *.Example.NET. "}, Challenge: settingsapi.ChallengeDNS01Hook}, d)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Challenge != acme.ChallengeDNS01 || cfg.DNSHook != d.DNSHook || cfg.Domains[0] != "*.example.net" ||
		!cfg.AcceptTOS || cfg.StateDir != "/var/lib/csd/acme" || cfg.HTTPAddr != d.HTTPAddr || cfg.Fallback != nil {
		t.Fatalf("%+v", cfg)
	}
	cfg, err = ACMEConfig(settingsapi.ACME{Enabled: true, Domains: []string{"csd.example.net"}}, ACMEDeps{StateDir: "/s"})
	if err != nil || cfg.Challenge != acme.ChallengeHTTP01 {
		t.Fatal(cfg, err)
	}
	if _, err := ACMEConfig(settingsapi.ACME{Enabled: true, Domains: []string{"*.example.net"}, Challenge: "http-01"}, ACMEDeps{StateDir: "/s"}); err == nil {
		t.Fatal("wildcard needs dns-01")
	}
	if _, err := ACMEConfig(settingsapi.ACME{Enabled: false, Domains: []string{"csd.example.net"}}, ACMEDeps{StateDir: "/s"}); err == nil {
		t.Fatal("TOS acceptance follows enabled")
	}
	if _, err := (nopProvider{}).GetCertificate(nil); err == nil {
		t.Fatal("nop provider")
	}
}

func TestChallengeMiddleware(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) })
	if h := ChallengeMiddleware(nil, next); h == nil {
		t.Fatal("nil manager")
	} else {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", ChallengePrefix+"tok", nil))
		if w.Code != 299 {
			t.Fatal("nil manager passes through", w.Code)
		}
	}
	on := settingsapi.ACME{Enabled: true, DirectoryURL: "https://acme.example.net/dir", Domains: []string{"csd.example.net"}, Challenge: "http-01"}
	m, _, err := NewACME(ACMEDeps{StateDir: t.TempDir(), Settings: acmeSettings(on), Fallback: staticProvider{}})
	if err != nil {
		t.Fatal(err)
	}
	h := ChallengeMiddleware(m, next)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", ChallengePrefix+"unknown", nil))
	if w.Code != 404 {
		t.Fatal("unknown token", w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/status", nil))
	if w.Code != 299 {
		t.Fatal("other paths pass through", w.Code)
	}
}

func TestACMEConfigCAPEMTrustsPrivateCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer srv.Close()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	cfg, err := ACMEConfig(settingsapi.ACME{Enabled: true, DirectoryURL: srv.URL + "/dir", Domains: []string{"csd.example.net"}, CAPEM: caPEM},
		ACMEDeps{StateDir: "/s"})
	if err != nil || cfg.HTTPClient == nil {
		t.Fatalf("%v %v", cfg.HTTPClient, err)
	}
	resp, err := cfg.HTTPClient.Get(srv.URL)
	if err != nil {
		t.Fatalf("private CA not trusted: %v", err)
	}
	resp.Body.Close()
	// without ca_pem the default client does not trust it
	if _, err := http.DefaultClient.Get(srv.URL); err == nil {
		t.Fatal("expected the test CA to be untrusted by default")
	}
	// an explicit HTTPClient wins
	own := &http.Client{}
	cfg, err = ACMEConfig(settingsapi.ACME{Enabled: true, DirectoryURL: srv.URL + "/dir", Domains: []string{"csd.example.net"}, CAPEM: caPEM},
		ACMEDeps{StateDir: "/s", HTTPClient: own})
	if err != nil || cfg.HTTPClient != own {
		t.Fatal("explicit client replaced")
	}
	if _, err := ACMEConfig(settingsapi.ACME{Enabled: true, DirectoryURL: srv.URL + "/dir", Domains: []string{"csd.example.net"}, CAPEM: "junk"},
		ACMEDeps{StateDir: "/s"}); err == nil {
		t.Fatal("junk ca_pem accepted")
	}
}
