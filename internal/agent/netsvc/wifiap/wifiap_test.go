package wifiap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/dnsmasq"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/nat"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var update = flag.Bool("update", false, "rewrite golden files")

const pass = "correct-horse-battery"

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read golden (run with -update): %v", err)
	}
	if string(want) != got {
		t.Errorf("%s mismatch\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

func code(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func apSpec() Spec {
	return Spec{ID: "ap1", Interface: "wlan0", SSID: "csd-service", Security: WPA2, Channel: 6, Country: "se"}
}

func TestRenderGolden(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*Spec)
	}{
		{"wpa2.conf", func(*Spec) {}},
		{"wpa3-5ghz.conf", func(s *Spec) { s.Security, s.Channel, s.Hidden = WPA3, 36, true }},
		{"transition.conf", func(s *Spec) { s.Security, s.SSID = WPA2WPA3, "Lab Wi-Fi ✓" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := apSpec()
			c.mod(&s)
			if err := s.Validate(); err != nil {
				t.Fatal(err)
			}
			golden(t, c.name, Render(s, "golden-passphrase"))
		})
	}
}

func TestValidate(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*Spec)
		want string
	}{
		{"ok default security", func(s *Spec) { s.Security = "" }, ""},
		{"id", func(s *Spec) { s.ID = "a/b" }, "invalid id"},
		{"iface", func(s *Spec) { s.Interface = "" }, "interface"},
		{"ssid empty", func(s *Spec) { s.SSID = "" }, "ssid"},
		{"ssid long", func(s *Spec) { s.SSID = strings.Repeat("x", 33) }, "ssid"},
		{"ssid utf8", func(s *Spec) { s.SSID = "\xff" }, "ssid"},
		{"ssid newline", func(s *Spec) { s.SSID = "x\nwpa=0" }, "control"},
		{"security", func(s *Spec) { s.Security = "wep" }, "security"},
		{"channel", func(s *Spec) { s.Channel = 15 }, "channel"},
		{"channel 0", func(s *Spec) { s.Channel = 0 }, "channel"},
		{"country missing", func(s *Spec) { s.Country = "" }, "country"},
		{"country bad", func(s *Spec) { s.Country = "SWE" }, "country"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := apSpec()
			c.mod(&s)
			err := s.Validate()
			if c.want == "" {
				if err != nil || s.Security != WPA2 || s.Country != "SE" {
					t.Fatal(err, s)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) || code(err) != contracts.ErrInvalid {
				t.Fatalf("err %v want %q", err, c.want)
			}
		})
	}
}

func TestPassphraseAndHWMode(t *testing.T) {
	for p, ok := range map[string]bool{"12345678": true, strings.Repeat("a", 63): true, "short": false, strings.Repeat("a", 64): false, "pass\nword1": false, "påssword1": false} {
		if (ValidatePassphrase(p) == nil) != ok {
			t.Errorf("passphrase %q", p)
		}
	}
	for ch, want := range map[int]string{1: "g", 14: "g", 36: "a", 165: "a", 15: "", 37: "", -1: ""} {
		if HWMode(ch) != want {
			t.Errorf("HWMode(%d)", ch)
		}
	}
}

func TestSecretRedaction(t *testing.T) {
	s := Secret("topsecret")
	b, _ := json.Marshal(struct{ P Secret }{s})
	txt, _ := s.MarshalText()
	if strings.Contains(string(b), "topsecret") || fmt.Sprint(s) != "[redacted]" || fmt.Sprintf("%#v", s) != "[redacted]" || string(txt) != "[redacted]" {
		t.Fatal("secret leaked")
	}
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "p", s)
	if strings.Contains(buf.String(), "topsecret") {
		t.Fatal("leaked to slog")
	}
	var req StartRequest
	if err := json.Unmarshal([]byte(`{"id":"a","passphrase":"topsecret"}`), &req); err != nil || string(req.Passphrase) != "topsecret" {
		t.Fatal("decode", err)
	}
}

type env struct {
	r   *systest.Runner
	fs  *systest.FS
	nl  *systest.Netlink
	clk *systest.Clock
	st  *persist.Store
	ap  *Manager
	dm  *dnsmasq.Manager
	nm  *nat.Manager
	sap *ServiceAPs
	sec map[string]string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{r: systest.NewRunner(), fs: systest.NewFS(), clk: systest.NewClock(), sec: map[string]string{}}
	e.nl = systest.NewNetlink(
		sys.Link{Name: "eth0", Addrs: []netip.Prefix{netip.MustParsePrefix("198.51.100.10/24")}},
		sys.Link{Name: "wlan0"},
		sys.Link{Name: "wlan1"},
	)
	e.fs.Set(nat.DefaultForwardPath, "0\n")
	var err error
	if e.st, err = persist.Open(e.fs, "/var/lib/csd/netsvc/services.json", e.clk); err != nil {
		t.Fatal(err)
	}
	mgmt := sys.NewManagementSet("eth0", "wlan1")
	src := func(id string) (string, error) {
		if p, ok := e.sec[id]; ok {
			return p, nil
		}
		return "", errors.New("not in vault")
	}
	e.ap = New(Config{Runner: e.r, FS: e.fs, Mgmt: mgmt, Clock: e.clk, Store: e.st, SecretSource: src, MaxAPs: 2, MinBackoff: time.Second, MaxRestarts: 3})
	e.dm = dnsmasq.New(dnsmasq.Config{Runner: e.r, FS: e.fs, Netlink: e.nl, Mgmt: mgmt, Clock: e.clk})
	if e.nm, err = nat.New(nat.Config{Runner: e.r, FS: e.fs}); err != nil {
		t.Fatal(err)
	}
	e.sap = NewServiceAPs(ServiceAPConfig{AP: e.ap, DNSMasq: e.dm, NAT: e.nm, Netlink: e.nl, Store: e.st, SecretSource: src})
	t.Cleanup(func() { e.sap.Close(context.Background()); e.ap.Close(); e.dm.Close() })
	return e
}

func TestAPLifecycleAndWipe(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	st, err := e.ap.Start(ctx, apSpec(), pass)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != string(sys.ProcRunning) || st.Process == nil {
		t.Fatalf("status %+v", st)
	}
	conf := "/run/csd/hostapd/ap1.conf"
	if c, ok := e.fs.Get(conf); !ok || !strings.Contains(c, "wpa_passphrase="+pass) {
		t.Fatal("config missing")
	}
	if e.fs.Mode(conf) != 0o600 {
		t.Fatalf("mode %v", e.fs.Mode(conf))
	}
	if got := e.r.CommandLines(); len(got) != 1 || got[0] != "hostapd "+conf {
		t.Fatalf("cmd %v", got)
	}
	// Passphrase is never persisted or returned.
	raw, _ := e.fs.Get("/var/lib/csd/netsvc/services.json")
	b, _ := json.Marshal(st)
	if strings.Contains(raw, pass) || strings.Contains(string(b), pass) {
		t.Fatal("passphrase leaked into store/status")
	}
	if _, err := e.ap.Get("ap1"); err != nil {
		t.Fatal(err)
	}
	if len(e.ap.List()) != 1 {
		t.Fatal("list")
	}
	// Replace.
	if _, err := e.ap.Start(ctx, apSpec(), pass+"2"); err != nil {
		t.Fatal(err)
	}
	if err := e.ap.Stop(ctx, "ap1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.fs.Get(conf); ok {
		t.Fatal("config not wiped")
	}
	if _, ok := e.st.Get(Kind, "ap1"); ok {
		t.Fatal("store not cleaned")
	}
	if code(e.ap.Stop(ctx, "ap1")) != contracts.ErrNotFound {
		t.Fatal("stop twice")
	}
	if _, err := e.ap.Get("ap1"); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
}

func TestAPRefusals(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	m := apSpec()
	m.ID, m.Interface = "apm", "wlan1"
	if _, err := e.ap.Start(ctx, m, pass); code(err) != contracts.ErrConflict || !strings.Contains(err.Error(), "confirm_management") {
		t.Fatalf("mgmt %v", err)
	}
	m.ConfirmManagement = true
	if _, err := e.ap.Start(ctx, m, pass); err != nil {
		t.Fatalf("confirmed: %v", err)
	}
	if _, err := e.ap.Start(ctx, apSpec(), "short"); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if _, err := e.ap.Start(ctx, Spec{}, pass); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	dup := apSpec()
	dup.ID, dup.Interface = "ap2", "wlan1"
	if _, err := e.ap.Start(ctx, dup, pass); code(err) != contracts.ErrConflict {
		t.Fatalf("dup iface %v", err)
	}
	if _, err := e.ap.Start(ctx, apSpec(), pass); err != nil {
		t.Fatal(err)
	}
	third := apSpec()
	third.ID, third.Interface = "ap3", "wlan2"
	if _, err := e.ap.Start(ctx, third, pass); code(err) != contracts.ErrResourceLimit {
		t.Fatalf("limit %v", err)
	}
}

func TestAPStartFailures(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.r.StartHook = func(sys.Cmd, *systest.Process) error { return errors.New("no hostapd") }
	if _, err := e.ap.Start(ctx, apSpec(), pass); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	if _, ok := e.fs.Get("/run/csd/hostapd/ap1.conf"); ok {
		t.Fatal("conf not wiped after failed start")
	}
	e.r.StartHook = nil
	e.fs.FailWrite["/run/csd/hostapd/ap1.conf"] = errors.New("enospc")
	if _, err := e.ap.Start(ctx, apSpec(), pass); err == nil {
		t.Fatal("want write error")
	}
	delete(e.fs.FailWrite, "/run/csd/hostapd/ap1.conf")
	e.fs.FailWrite["/var/lib/csd/netsvc/services.json"] = errors.New("ro")
	if _, err := e.ap.Start(ctx, apSpec(), pass); err == nil {
		t.Fatal("want store error")
	}
	if len(e.ap.List()) != 0 {
		t.Fatal("left running")
	}
}

func TestAPSupervisionRestart(t *testing.T) {
	e := newEnv(t)
	if _, err := e.ap.Start(context.Background(), apSpec(), pass); err != nil {
		t.Fatal(err)
	}
	e.r.LastProc().Exit(errors.New("exit status 1"))
	if !e.clk.WaitForWaiters(1) {
		t.Fatal("no backoff")
	}
	e.clk.Advance(time.Second)
	deadline := time.Now().Add(2 * time.Second)
	for len(e.r.Procs()) < 2 {
		if time.Now().After(deadline) {
			t.Fatal("not restarted")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestAPRestore(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	s := apSpec()
	s.Persistent = true
	raw, _ := json.Marshal(s)
	rs := e.ap.Restorer()
	// No secret: parked.
	if err := rs.Restore(ctx, persist.Spec{ID: "ap1", Kind: Kind, Persistent: true, Config: raw}); err != nil {
		t.Fatal(err)
	}
	st, _ := e.ap.Get("ap1")
	if st.State != StateNeedsSecret || st.Process != nil {
		t.Fatalf("state %+v", st)
	}
	if len(e.r.Procs()) != 0 {
		t.Fatal("started without secret")
	}
	if _, err := e.ap.ProvideSecret(ctx, "ap1", "bad"); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if st, _ := e.ap.Get("ap1"); st.State != StateNeedsSecret {
		t.Fatal("lost after failed secret")
	}
	if st, err := e.ap.ProvideSecret(ctx, "ap1", pass); err != nil || st.State != string(sys.ProcRunning) {
		t.Fatal(st, err)
	}
	if _, err := e.ap.ProvideSecret(ctx, "ap1", pass); code(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
	if _, err := e.ap.ProvideSecret(ctx, "zz", pass); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	// With secret: started directly.
	e.sec["ap2"] = pass
	s2 := apSpec()
	s2.ID, s2.Interface = "ap2", "wlan2"
	raw2, _ := json.Marshal(s2)
	if err := rs.Restore(ctx, persist.Spec{ID: "ap2", Kind: Kind, Persistent: true, Config: raw2}); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.ap.Get("ap2"); st.State != string(sys.ProcRunning) {
		t.Fatal(st)
	}
	if err := rs.Restore(ctx, persist.Spec{Config: []byte("{")}); err == nil {
		t.Fatal("bad json")
	}
	bad, _ := json.Marshal(Spec{ID: "x"})
	if err := rs.Restore(ctx, persist.Spec{Config: bad}); err == nil {
		t.Fatal("invalid spec")
	}
	// Cleanup wipes a leftover config.
	e.fs.Set("/run/csd/hostapd/old.conf", "wpa_passphrase=x")
	if err := rs.Cleanup(ctx, persist.Spec{ID: "old"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.fs.Get("/run/csd/hostapd/old.conf"); ok {
		t.Fatal("not wiped")
	}
	if err := rs.Cleanup(ctx, persist.Spec{ID: "../x"}); err != nil {
		t.Fatal(err)
	}
	if err := e.ap.StopInternal(ctx, "ap2"); err != nil {
		t.Fatal(err)
	}
}

func TestWipeOSFS(t *testing.T) {
	dir := t.TempDir()
	fs := sys.OSFS{Root: dir}
	if err := fs.WriteFile("/run/x.conf", []byte("wpa_passphrase=secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Keep a hard link to observe the in-place overwrite.
	link := filepath.Join(dir, "observer")
	if err := os.Link(filepath.Join(dir, "run/x.conf"), link); err != nil {
		t.Fatal(err)
	}
	if err := wipe(fs, "/run/x.conf"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "run/x.conf")); !os.IsNotExist(err) {
		t.Fatal("not removed")
	}
	b, _ := os.ReadFile(link)
	if len(b) != len("wpa_passphrase=secret") || strings.Trim(string(b), "\x00") != "" {
		t.Fatalf("not zeroed in place: %q", b)
	}
	if err := wipe(fs, "/run/missing"); err != nil {
		t.Fatal(err)
	}
	// Unreadable path (not a file) -> open error.
	if err := os.MkdirAll(filepath.Join(dir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := wipe(fs, "/d"); err == nil {
		t.Fatal("want error wiping a directory")
	}
	mem := systest.NewFS()
	mem.Set("/a", "secret")
	mem.FailWrite["/a"] = errors.New("ro")
	if err := wipe(mem, "/a"); err == nil {
		t.Fatal("want write error")
	}
}

func sapSpec() ServiceAPSpec {
	return ServiceAPSpec{
		ID:        "field",
		AP:        Spec{Interface: "wlan0", SSID: "csd-field", Channel: 11, Country: "SE"},
		Address:   netip.MustParsePrefix("192.0.2.1/24"),
		Records:   []dnsmasq.Record{{Name: "fmg.lab", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}},
		Upstreams: []string{"198.51.100.53"},
		Upstream:  "eth0",
	}
}

func TestServiceAPLifecycle(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	st, err := e.sap.Start(ctx, sapSpec(), pass)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != string(sys.ProcRunning) || !st.AddressAdded || st.AP == nil || st.DNSMasq == nil || st.NAT == nil {
		t.Fatalf("status %+v", st)
	}
	if l, _ := e.nl.LinkByName("wlan0"); len(l.Addrs) != 1 {
		t.Fatal("address not assigned")
	}
	if fwd, _ := e.fs.Get(nat.DefaultForwardPath); strings.TrimSpace(fwd) != "1" {
		t.Fatal("forwarding off")
	}
	conf, _ := e.fs.Get("/run/csd/dnsmasq/sap-field.conf")
	for _, want := range []string{"interface=wlan0", "dhcp-option=option:router,192.0.2.1", "host-record=fmg.lab,192.0.2.10", "server=198.51.100.53"} {
		if !strings.Contains(conf, want) {
			t.Errorf("dnsmasq conf missing %q", want)
		}
	}
	if sp, ok := e.st.Get(ServiceAPKind, "field"); !ok || strings.Contains(string(sp.Config), pass) {
		t.Fatal("store")
	}
	if len(e.st.List(Kind)) != 0 || len(e.st.List(dnsmasq.Kind)) != 0 {
		t.Fatal("sub-components must not be stored separately")
	}
	if _, err := e.sap.Get("field"); err != nil {
		t.Fatal(err)
	}
	if len(e.sap.List()) != 1 {
		t.Fatal("list")
	}
	// Replace.
	if _, err := e.sap.Start(ctx, sapSpec(), pass); err != nil {
		t.Fatal(err)
	}
	if err := e.sap.Stop(ctx, "field"); err != nil {
		t.Fatal(err)
	}
	if l, _ := e.nl.LinkByName("wlan0"); len(l.Addrs) != 0 {
		t.Fatal("address not removed")
	}
	if fwd, _ := e.fs.Get(nat.DefaultForwardPath); strings.TrimSpace(fwd) != "0" {
		t.Fatal("forwarding not restored")
	}
	if len(e.ap.List()) != 0 || len(e.dm.List()) != 0 || len(e.nm.Status().Rules) != 0 {
		t.Fatal("components left")
	}
	if code(e.sap.Stop(ctx, "field")) != contracts.ErrNotFound {
		t.Fatal("stop twice")
	}
	if _, err := e.sap.Get("field"); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
}

func TestServiceAPNoUpstreamKeepsExistingAddress(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if err := e.nl.AddrAdd("wlan0", netip.MustParsePrefix("192.0.2.1/24")); err != nil {
		t.Fatal(err)
	}
	s := sapSpec()
	s.Upstream = ""
	st, err := e.sap.Start(ctx, s, pass)
	if err != nil {
		t.Fatal(err)
	}
	if st.AddressAdded || st.NAT != nil {
		t.Fatalf("%+v", st)
	}
	if err := e.sap.Stop(ctx, "field"); err != nil {
		t.Fatal(err)
	}
	if l, _ := e.nl.LinkByName("wlan0"); len(l.Addrs) != 1 {
		t.Fatal("pre-existing address removed")
	}
}

func TestServiceAPValidationAndRollback(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	cases := []struct {
		name string
		mod  func(*ServiceAPSpec)
		pass string
		want contracts.ErrorCode
	}{
		{"id", func(s *ServiceAPSpec) { s.ID = strings.Repeat("a", 61) }, pass, contracts.ErrInvalid},
		{"ap", func(s *ServiceAPSpec) { s.AP.Country = "" }, pass, contracts.ErrInvalid},
		{"addr v6", func(s *ServiceAPSpec) { s.Address = netip.MustParsePrefix("2001:db8::1/64") }, pass, contracts.ErrInvalid},
		{"addr network", func(s *ServiceAPSpec) { s.Address = netip.MustParsePrefix("192.0.2.0/24") }, pass, contracts.ErrInvalid},
		{"upstream bad", func(s *ServiceAPSpec) { s.Upstream = "lo" }, pass, contracts.ErrInvalid},
		{"upstream same", func(s *ServiceAPSpec) { s.Upstream = "wlan0" }, pass, contracts.ErrInvalid},
		{"pass", func(*ServiceAPSpec) {}, "x", contracts.ErrInvalid},
		{"mgmt", func(s *ServiceAPSpec) { s.AP.Interface = "wlan1"; s.Upstream = "eth0" }, pass, contracts.ErrConflict},
		{"no iface", func(s *ServiceAPSpec) { s.AP.Interface = "wlan9" }, pass, contracts.ErrNotFound},
		{"dnsmasq invalid", func(s *ServiceAPSpec) { s.RangeStart = netip.MustParseAddr("198.51.100.5") }, pass, contracts.ErrInvalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := sapSpec()
			c.mod(&s)
			if _, err := e.sap.Start(ctx, s, c.pass); code(err) != c.want {
				t.Fatalf("err %v want %s", err, c.want)
			}
			if l, _ := e.nl.LinkByName("wlan0"); len(l.Addrs) != 0 {
				t.Fatal("address not rolled back")
			}
			if len(e.ap.List()) != 0 || len(e.dm.List()) != 0 {
				t.Fatal("components not rolled back")
			}
		})
	}
	// NAT failure rolls back everything.
	e.r.On("nft", systest.Fail(1, "nft broken"))
	if _, err := e.sap.Start(ctx, sapSpec(), pass); err == nil {
		t.Fatal("want nat error")
	}
	if len(e.ap.List()) != 0 || len(e.dm.List()) != 0 {
		t.Fatal("not rolled back after NAT failure")
	}
	e.r.On("nft", nil)
	// AddrAdd failure.
	e.nl.Fail["addr add"] = errors.New("eperm")
	if _, err := e.sap.Start(ctx, sapSpec(), pass); err == nil {
		t.Fatal("want addr error")
	}
	delete(e.nl.Fail, "addr add")
	// Store failure.
	e.fs.FailWrite["/var/lib/csd/netsvc/services.json"] = errors.New("ro")
	if _, err := e.sap.Start(ctx, sapSpec(), pass); err == nil {
		t.Fatal("want store error")
	}
	delete(e.fs.FailWrite, "/var/lib/csd/netsvc/services.json")
	if len(e.sap.List()) != 0 || len(e.ap.List()) != 0 {
		t.Fatal("left after store failure")
	}
	// NAT not configured.
	noNAT := NewServiceAPs(ServiceAPConfig{AP: e.ap, DNSMasq: e.dm, Netlink: e.nl})
	if _, err := noNAT.Start(ctx, sapSpec(), pass); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	// Limit.
	lim := NewServiceAPs(ServiceAPConfig{AP: e.ap, DNSMasq: e.dm, NAT: e.nm, Netlink: e.nl, MaxServiceAP: 1})
	s := sapSpec()
	s.Upstream = ""
	if _, err := lim.Start(ctx, s, pass); err != nil {
		t.Fatal(err)
	}
	s2 := s
	s2.ID = "other"
	s2.AP.Interface = "wlan2"
	if _, err := lim.Start(ctx, s2, pass); code(err) != contracts.ErrResourceLimit {
		t.Fatal(err)
	}
	lim.Close(ctx)
}

func TestServiceAPRestore(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	s := sapSpec()
	s.Persistent = true
	raw, _ := json.Marshal(storedServiceAP{Spec: s})
	rs := e.sap.Restorer()
	if err := rs.Restore(ctx, persist.Spec{ID: "field", Kind: ServiceAPKind, Persistent: true, Config: raw}); err != nil {
		t.Fatal(err)
	}
	st, _ := e.sap.Get("field")
	if st.State != StateNeedsSecret || st.AP != nil {
		t.Fatalf("%+v", st)
	}
	if _, err := e.sap.ProvideSecret(ctx, "field", "bad"); err == nil {
		t.Fatal("bad secret accepted")
	}
	if st, err := e.sap.ProvideSecret(ctx, "field", pass); err != nil || st.State != string(sys.ProcRunning) {
		t.Fatal(st, err)
	}
	if _, err := e.sap.ProvideSecret(ctx, "field", pass); code(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
	if _, err := e.sap.ProvideSecret(ctx, "nope", pass); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	e.sap.Close(ctx)

	// With a secret from the source.
	e.sec["field"] = pass
	if err := rs.Restore(ctx, persist.Spec{ID: "field", Kind: ServiceAPKind, Persistent: true, Config: raw}); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.sap.Get("field"); st.State != string(sys.ProcRunning) {
		t.Fatal(st)
	}
	e.sap.Close(ctx)
	if err := rs.Restore(ctx, persist.Spec{Config: []byte("x")}); err == nil {
		t.Fatal("bad json")
	}
	bad, _ := json.Marshal(storedServiceAP{Spec: ServiceAPSpec{ID: "b"}})
	if err := rs.Restore(ctx, persist.Spec{Config: bad}); err == nil {
		t.Fatal("invalid")
	}

	// Cleanup of a temporary leftover.
	if err := e.nl.AddrAdd("wlan0", s.Address); err != nil {
		t.Fatal(err)
	}
	e.fs.Set("/run/csd/hostapd/sap-field.conf", "secret")
	e.fs.Set("/run/csd/dnsmasq/sap-field.conf", "x")
	rawTmp, _ := json.Marshal(storedServiceAP{Spec: s, AddressAdded: true})
	if err := rs.Cleanup(ctx, persist.Spec{ID: "field", Config: rawTmp}); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.fs.Get("/run/csd/hostapd/sap-field.conf"); ok {
		t.Fatal("hostapd conf left")
	}
	if _, ok := e.fs.Get("/run/csd/dnsmasq/sap-field.conf"); ok {
		t.Fatal("dnsmasq conf left")
	}
	if l, _ := e.nl.LinkByName("wlan0"); len(l.Addrs) != 0 {
		t.Fatal("address left")
	}
	if err := rs.Cleanup(ctx, persist.Spec{Config: []byte("x")}); err == nil {
		t.Fatal("bad json")
	}
	badID, _ := json.Marshal(storedServiceAP{Spec: ServiceAPSpec{ID: "../x"}})
	if err := rs.Cleanup(ctx, persist.Spec{Config: badID}); err != nil {
		t.Fatal(err)
	}
}

func TestHTTP(t *testing.T) {
	e := newEnv(t)
	mux := http.NewServeMux()
	e.ap.Register(mux, httpx.AllowAll)
	e.sap.Register(mux, httpx.AllowAll)
	do := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec
	}
	apBody := `{"id":"ap1","interface":"wlan0","ssid":"x-ssid","channel":1,"country":"SE","persistent":true,"passphrase":"` + pass + `"}`
	rec := do("POST", Base, apBody)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), pass) {
		t.Fatalf("post %d %s", rec.Code, rec.Body)
	}
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{"POST", Base, `{"nope":1}`, 400},
		{"GET", Base, "", 200},
		{"GET", Base + "/ap1", "", 200},
		{"POST", Base + "/ap1/secret", `{"passphrase":"` + pass + `"}`, 409},
		{"POST", Base + "/ap1/secret", `{"x":1}`, 400},
		{"DELETE", Base + "/ap1", "", 204},
		{"GET", Base + "/ap1", "", 404},
	} {
		if rec := do(c.method, c.path, c.body); rec.Code != c.want {
			t.Fatalf("%s %s = %d %s", c.method, c.path, rec.Code, rec.Body)
		}
	}
	sb, _ := json.Marshal(ServiceAPRequest{ServiceAPSpec: sapSpec()})
	var m map[string]any
	_ = json.Unmarshal(sb, &m)
	m["passphrase"] = pass
	sb, _ = json.Marshal(m)
	rec = do("POST", ServiceAPBase, string(sb))
	if rec.Code != 200 || strings.Contains(rec.Body.String(), pass) {
		t.Fatalf("sap post %d %s", rec.Code, rec.Body)
	}
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{"POST", ServiceAPBase, `[`, 400},
		{"GET", ServiceAPBase, "", 200},
		{"GET", ServiceAPBase + "/field", "", 200},
		{"POST", ServiceAPBase + "/field/secret", `{"passphrase":"` + pass + `"}`, 409},
		{"POST", ServiceAPBase + "/field/secret", `{`, 400},
		{"DELETE", ServiceAPBase + "/field", "", 204},
		{"GET", ServiceAPBase + "/field", "", 404},
	} {
		if rec := do(c.method, c.path, c.body); rec.Code != c.want {
			t.Fatalf("%s %s = %d %s", c.method, c.path, rec.Code, rec.Body)
		}
	}
}
