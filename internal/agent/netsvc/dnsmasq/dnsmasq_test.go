package dnsmasq

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var update = flag.Bool("update", false, "rewrite golden files")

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

func a(s string) netip.Addr    { return netip.MustParseAddr(s) }
func pf(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func code(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func fullSpec() Spec {
	return Spec{
		ID:        "lab1",
		Interface: "eth1",
		DHCP: DHCP{
			Enabled:    true,
			Subnet:     pf("192.0.2.0/24"),
			RangeStart: a("192.0.2.100"),
			RangeEnd:   a("192.0.2.150"),
			Gateway:    a("192.0.2.1"),
			DNSServers: []netip.Addr{a("192.0.2.1")},
			LeaseTime:  contracts.Duration(time.Hour),
			Domain:     "lab",
		},
		DNS: DNS{
			Enabled: true,
			Records: []Record{
				{Name: "FortiManager.lab.", Addrs: []netip.Addr{a("192.0.2.10")}},
				{Name: "apps.lab", Addrs: []netip.Addr{a("192.0.2.11")}, Wildcard: true},
			},
			Upstreams: []string{"198.51.100.53", "198.51.100.54:5353"},
		},
	}
}

func TestRenderGolden(t *testing.T) {
	p := Paths{Config: "/run/csd/dnsmasq/x.conf", Leases: "/var/lib/csd/dnsmasq/x.leases", PID: "/run/csd/dnsmasq/x.pid"}
	cases := []struct {
		name string
		spec Spec
	}{
		{"full.conf", fullSpec()},
		{"dhcp-only.conf", Spec{ID: "x", Interface: "usb0", DHCP: DHCP{Enabled: true, Subnet: pf("198.51.100.0/24")}}},
		{"dns-only.conf", Spec{ID: "x", Interface: "eth0.20", DNS: DNS{Enabled: true, UseSystemResolv: true, Records: []Record{{Name: "fw.lab", Addrs: []netip.Addr{a("192.0.2.1"), a("2001:db8::1")}}}}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := c.spec
			if err := s.Normalize(); err != nil {
				t.Fatal(err)
			}
			golden(t, c.name, Render(s, p))
		})
	}
}

func TestNormalizeErrors(t *testing.T) {
	base := func(f func(*Spec)) Spec { s := fullSpec(); f(&s); return s }
	cases := []struct {
		name string
		spec Spec
		want string
	}{
		{"bad id", base(func(s *Spec) { s.ID = "../x" }), "invalid id"},
		{"bad iface", base(func(s *Spec) { s.Interface = "eth0\nfoo" }), "invalid interface"},
		{"lo", base(func(s *Spec) { s.Interface = "lo" }), "invalid interface"},
		{"nothing", base(func(s *Spec) { s.DHCP.Enabled = false; s.DNS.Enabled = false }), "at least one"},
		{"v6 subnet", base(func(s *Spec) { s.DHCP.Subnet = pf("2001:db8::/64") }), "IPv4 prefix"},
		{"no subnet", base(func(s *Spec) { s.DHCP.Subnet = netip.Prefix{} }), "IPv4 prefix"},
		{"tiny", base(func(s *Spec) { s.DHCP.Subnet = pf("192.0.2.0/31") }), "between"},
		{"start outside", base(func(s *Spec) { s.DHCP.RangeStart = a("198.51.100.1") }), "range_start"},
		{"end broadcast", base(func(s *Spec) { s.DHCP.RangeEnd = a("192.0.2.255") }), "range_end"},
		{"order", base(func(s *Spec) { s.DHCP.RangeStart = a("192.0.2.200") }), "after range_end"},
		{"gw outside", base(func(s *Spec) { s.DHCP.Gateway = a("198.51.100.1") }), "gateway"},
		{"gw in pool", base(func(s *Spec) { s.DHCP.Gateway = a("192.0.2.120") }), "inside the pool"},
		{"dns v6", base(func(s *Spec) { s.DHCP.DNSServers = []netip.Addr{a("2001:db8::1")} }), "not IPv4"},
		{"dns many", base(func(s *Spec) { s.DHCP.DNSServers = make([]netip.Addr, 9) }), "too many dhcp.dns_servers"},
		{"lease short", base(func(s *Spec) { s.DHCP.LeaseTime = contracts.Duration(time.Minute) }), "lease_time"},
		{"domain", base(func(s *Spec) { s.DHCP.Domain = "bad domain" }), "domain"},
		{"record name", base(func(s *Spec) { s.DNS.Records[0].Name = "a\nserver=198.51.100.53" }), "record name"},
		{"record empty", base(func(s *Spec) { s.DNS.Records[0].Addrs = nil }), "needs 1..8"},
		{"record addr", base(func(s *Spec) { s.DNS.Records[0].Addrs = []netip.Addr{{}} }), "invalid address"},
		{"records many", base(func(s *Spec) { s.DNS.Records = make([]Record, MaxRecords+1) }), "too many dns.records"},
		{"upstreams many", base(func(s *Spec) { s.DNS.Upstreams = make([]string, MaxUpstreams+1) }), "too many dns.upstreams"},
		{"upstream bad", base(func(s *Spec) { s.DNS.Upstreams = []string{"198.51.100.53#53"} }), "upstream"},
		{"dns disabled with records", base(func(s *Spec) { s.DNS.Enabled = false }), "dns is disabled"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.spec.Normalize()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			if code(err) != contracts.ErrInvalid {
				t.Fatalf("code = %s", code(err))
			}
		})
	}
}

func TestNormalizeDefaults(t *testing.T) {
	cases := []struct {
		subnet     string
		start, end string
	}{
		{"192.0.2.0/24", "192.0.2.100", "192.0.2.199"},
		{"192.0.2.0/25", "192.0.2.100", "192.0.2.126"},
		{"192.0.2.16/28", "192.0.2.17", "192.0.2.30"},
		{"192.0.2.77/24", "192.0.2.100", "192.0.2.199"}, // masked
	}
	for _, c := range cases {
		s := Spec{ID: "d", Interface: "eth1", DHCP: DHCP{Enabled: true, Subnet: pf(c.subnet)}}
		if err := s.Normalize(); err != nil {
			t.Fatalf("%s: %v", c.subnet, err)
		}
		if s.DHCP.RangeStart != a(c.start) || s.DHCP.RangeEnd != a(c.end) {
			t.Errorf("%s: range %s-%s, want %s-%s", c.subnet, s.DHCP.RangeStart, s.DHCP.RangeEnd, c.start, c.end)
		}
		if time.Duration(s.DHCP.LeaseTime) != DefaultLease {
			t.Errorf("lease default %v", s.DHCP.LeaseTime)
		}
	}
}

func TestValidHostname(t *testing.T) {
	cases := map[string]bool{
		"fortimanager.lab": true, "a": true, "a-b.c": true, "": false, "-a": false,
		"a..b": false, "a b": false, strings.Repeat("a", 64): false, strings.Repeat("a.", 127) + "a": false,
		"x_y": false,
	}
	for in, want := range cases {
		if got := ValidHostname(in); got != want {
			t.Errorf("ValidHostname(%q) = %v", in, got)
		}
	}
}

func TestParseUpstream(t *testing.T) {
	cases := []struct{ in, want string }{
		{"198.51.100.53", "198.51.100.53"},
		{"198.51.100.53:5353", "198.51.100.53#5353"},
		{"[2001:db8::53]:53", "2001:db8::53#53"},
		{"2001:db8::53", "2001:db8::53"},
		{"fe80::1%eth0", ""},
		{"198.51.100.53:0", ""},
		{"example.com", ""},
	}
	for _, c := range cases {
		got, err := parseUpstream(c.in)
		if c.want == "" {
			if err == nil {
				t.Errorf("%q: expected error", c.in)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%q = %q, %v", c.in, got, err)
		}
	}
}

func TestNetmaskAndLastHost(t *testing.T) {
	if netmask(pf("192.0.2.0/24")) != "255.255.255.0" || netmask(pf("10.0.0.0/8")) != "255.0.0.0" || netmask(pf("192.0.2.0/30")) != "255.255.255.252" {
		t.Fatal("netmask")
	}
	if lastHost(pf("192.0.2.0/24")) != a("192.0.2.254") {
		t.Fatal("lastHost")
	}
}

func TestParseLeases(t *testing.T) {
	data, err := os.ReadFile("testdata/sample.leases")
	if err != nil {
		t.Fatal(err)
	}
	ls := ParseLeases(data)
	if len(ls) != 4 {
		t.Fatalf("got %d leases: %+v", len(ls), ls)
	}
	if ls[0].MAC != "02:00:00:00:00:01" || ls[0].IP != a("192.0.2.101") || ls[0].Hostname != "fgt-lab-a" || ls[0].ClientID != "01:02:00:00:00:00:01" || !ls[0].Expires.Equal(time.Unix(1767323045, 0)) {
		t.Errorf("lease0 %+v", ls[0])
	}
	if !ls[1].Infinite || ls[1].Hostname != "" || ls[1].ClientID != "" || !ls[1].Expires.IsZero() {
		t.Errorf("lease1 %+v", ls[1])
	}
	if ls[2].ClientID != "" || ls[2].Hostname != "sw1" {
		t.Errorf("lease2 %+v", ls[2])
	}
	if ls[3].IAID != "12345" || ls[3].MAC != "" || !ls[3].IP.Is6() {
		t.Errorf("lease3 %+v", ls[3])
	}
	if ParseLeases(nil) != nil {
		t.Error("empty")
	}
	var big strings.Builder
	for i := 0; i < MaxLeases+10; i++ {
		big.WriteString("1767323045 02:00:00:00:00:01 192.0.2.101 * *\n")
	}
	if n := len(ParseLeases([]byte(big.String()))); n != MaxLeases {
		t.Errorf("bounded: %d", n)
	}
}

type env struct {
	r   *systest.Runner
	fs  *systest.FS
	nl  *systest.Netlink
	clk *systest.Clock
	st  *persist.Store
	m   *Manager
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{r: systest.NewRunner(), fs: systest.NewFS(), clk: systest.NewClock()}
	e.nl = systest.NewNetlink(
		sys.Link{Name: "eth0", Addrs: []netip.Prefix{pf("198.51.100.10/24")}},
		sys.Link{Name: "eth1", Addrs: []netip.Prefix{pf("192.0.2.1/24")}},
		sys.Link{Name: "usb0"},
	)
	var err error
	e.st, err = persist.Open(e.fs, "/var/lib/csd/netsvc/services.json", e.clk)
	if err != nil {
		t.Fatal(err)
	}
	e.m = New(Config{Runner: e.r, FS: e.fs, Netlink: e.nl, Mgmt: sys.NewManagementSet("eth0"), Clock: e.clk, Store: e.st, MaxInstances: 2, MinBackoff: time.Second, MaxBackoff: 4 * time.Second, MaxRestarts: 2})
	t.Cleanup(e.m.Close)
	return e
}

func TestManagerLifecycle(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	st, err := e.m.Start(ctx, fullSpec())
	if err != nil {
		t.Fatal(err)
	}
	if st.Process.State != sys.ProcRunning {
		t.Fatalf("state %s", st.Process.State)
	}
	conf, ok := e.fs.Get("/run/csd/dnsmasq/lab1.conf")
	if !ok || !strings.Contains(conf, "interface=eth1") || !strings.Contains(conf, "dhcp-leasefile=/var/lib/csd/dnsmasq/lab1.leases") {
		t.Fatalf("conf %q", conf)
	}
	lines := e.r.CommandLines()
	if len(lines) != 1 || lines[0] != "dnsmasq --conf-file=/run/csd/dnsmasq/lab1.conf --keep-in-foreground" {
		t.Fatalf("cmd %v", lines)
	}
	if sp, ok := e.st.Get(Kind, "lab1"); !ok || sp.Persistent {
		t.Fatalf("store %+v %v", sp, ok)
	}
	if g, err := e.m.Get("lab1"); err != nil || g.Spec.ID != "lab1" {
		t.Fatal(g, err)
	}
	if l := e.m.List(); len(l) != 1 {
		t.Fatal(l)
	}

	// Leases.
	if ls, err := e.m.Leases("lab1"); err != nil || len(ls) != 0 {
		t.Fatal(ls, err)
	}
	e.fs.Set("/var/lib/csd/dnsmasq/lab1.leases", "0 02:00:00:00:00:09 192.0.2.120 h1 *\n")
	if ls, err := e.m.Leases("lab1"); err != nil || len(ls) != 1 || !ls[0].Infinite {
		t.Fatal(ls, err)
	}

	// Replace in place.
	s2 := fullSpec()
	s2.Persistent = true
	if _, err := e.m.Start(ctx, s2); err != nil {
		t.Fatal(err)
	}
	if sp, _ := e.st.Get(Kind, "lab1"); !sp.Persistent {
		t.Fatal("not persistent after replace")
	}
	if len(e.r.Procs()) != 2 || e.r.Procs()[0].Signals() == nil {
		t.Fatal("old process not stopped")
	}

	if err := e.m.Stop(ctx, "lab1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.fs.Get("/run/csd/dnsmasq/lab1.conf"); ok {
		t.Fatal("config not removed")
	}
	if _, ok := e.st.Get(Kind, "lab1"); ok {
		t.Fatal("store not cleaned")
	}
	for _, f := range []func() error{
		func() error { return e.m.Stop(ctx, "lab1") },
		func() error { _, err := e.m.Get("lab1"); return err },
		func() error { _, err := e.m.Leases("lab1"); return err },
	} {
		if code(f()) != contracts.ErrNotFound {
			t.Fatal("want not_found")
		}
	}
}

func TestManagerChecks(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	mgmt := Spec{ID: "m", Interface: "eth0", DHCP: DHCP{Enabled: true, Subnet: pf("198.51.100.0/24")}}
	if _, err := e.m.Start(ctx, mgmt); code(err) != contracts.ErrConflict || !strings.Contains(err.Error(), "management") {
		t.Fatalf("mgmt: %v", err)
	}
	// DNS-only on management is allowed.
	if _, err := e.m.Start(ctx, Spec{ID: "m", Interface: "eth0", DNS: DNS{Enabled: true}}); err != nil {
		t.Fatalf("dns-only mgmt: %v", err)
	}
	if _, err := e.m.Start(ctx, Spec{ID: "n", Interface: "usb0", DHCP: DHCP{Enabled: true, Subnet: pf("192.0.2.0/24")}}); code(err) != contracts.ErrInvalid || !strings.Contains(err.Error(), "no IPv4 address") {
		t.Fatalf("no addr: %v", err)
	}
	if _, err := e.m.Start(ctx, Spec{ID: "n", Interface: "nope0", DNS: DNS{Enabled: true}}); code(err) != contracts.ErrNotFound {
		t.Fatalf("missing iface: %v", err)
	}
	inPool := fullSpec()
	inPool.DHCP.RangeStart, inPool.DHCP.Gateway = a("192.0.2.1"), netip.Addr{}
	if _, err := e.m.Start(ctx, inPool); err == nil || !strings.Contains(err.Error(), "inside the DHCP pool") {
		t.Fatalf("in pool: %v", err)
	}
	if _, err := e.m.Start(ctx, Spec{ID: "bad"}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if _, err := e.m.Start(ctx, fullSpec()); err != nil {
		t.Fatal(err)
	}
	// Same interface, other id.
	dup := fullSpec()
	dup.ID = "lab2"
	if _, err := e.m.Start(ctx, dup); code(err) != contracts.ErrConflict {
		t.Fatalf("dup iface: %v", err)
	}
	// Replace moving to an interface used by another instance.
	mv := fullSpec()
	mv.Interface, mv.DHCP = "eth0", DHCP{}
	if _, err := e.m.Start(ctx, mv); code(err) != contracts.ErrConflict {
		t.Fatalf("move: %v", err)
	}
	// Max instances (2): m + lab1 present.
	third := Spec{ID: "t", Interface: "usb0", DNS: DNS{Enabled: true}}
	if _, err := e.m.Start(ctx, third); code(err) != contracts.ErrResourceLimit {
		t.Fatalf("limit: %v", err)
	}
}

func TestStartFailures(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.r.StartHook = func(sys.Cmd, *systest.Process) error { return errors.New("exec: not found") }
	if _, err := e.m.Start(ctx, fullSpec()); code(err) != contracts.ErrUnavailable {
		t.Fatalf("exec: %v", err)
	}
	if _, ok := e.fs.Get("/run/csd/dnsmasq/lab1.conf"); ok {
		t.Fatal("conf left behind")
	}
	e.r.StartHook = nil
	e.fs.FailWrite["/run/csd/dnsmasq/lab1.conf"] = errors.New("disk full")
	if _, err := e.m.Start(ctx, fullSpec()); err == nil {
		t.Fatal("want write error")
	}
	delete(e.fs.FailWrite, "/run/csd/dnsmasq/lab1.conf")
	e.fs.FailWrite["/var/lib/csd/netsvc/services.json"] = errors.New("ro fs")
	if _, err := e.m.Start(ctx, fullSpec()); err == nil {
		t.Fatal("want store error")
	}
	if len(e.m.List()) != 0 {
		t.Fatal("instance left after store failure")
	}
	// Lease read error other than not-exist.
	delete(e.fs.FailWrite, "/var/lib/csd/netsvc/services.json")
	if _, err := e.m.Start(ctx, Spec{ID: "d", Interface: "eth1", DNS: DNS{Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	if ls, err := e.m.Leases("d"); err != nil || len(ls) != 0 {
		t.Fatal("dns-only leases", ls, err)
	}
}

func TestSupervisionRestart(t *testing.T) {
	e := newEnv(t)
	if _, err := e.m.Start(context.Background(), fullSpec()); err != nil {
		t.Fatal(err)
	}
	p1 := e.r.LastProc()
	p1.Exit(errors.New("exit status 1"))
	if !e.clk.WaitForWaiters(1) {
		t.Fatal("no backoff timer")
	}
	waitState(t, e.m, "lab1", sys.ProcBackoff)
	e.clk.Advance(time.Second)
	waitFor(t, func() bool { return len(e.r.Procs()) == 2 })
	waitState(t, e.m, "lab1", sys.ProcRunning)
	if st, _ := e.m.Get("lab1"); st.Process.Restarts != 1 || st.Process.LastError == "" {
		t.Fatalf("status %+v", st.Process)
	}
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("timeout")
		}
		time.Sleep(time.Millisecond)
	}
}

func waitState(t *testing.T, m *Manager, id string, want sys.ProcState) {
	t.Helper()
	waitFor(t, func() bool { st, _ := m.Get(id); return st.Process.State == want })
}

func TestRestorer(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	raw, _ := json.Marshal(fullSpec())
	rs := e.m.Restorer()
	if err := rs.Restore(ctx, persist.Spec{ID: "lab1", Kind: Kind, Persistent: true, Config: raw}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.Get("lab1"); err != nil {
		t.Fatal(err)
	}
	if err := rs.Restore(ctx, persist.Spec{Config: []byte("{")}); err == nil {
		t.Fatal("bad json")
	}
	e.fs.Set("/run/csd/dnsmasq/old.conf", "x")
	if err := rs.Cleanup(ctx, persist.Spec{ID: "old", Kind: Kind}); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.fs.Get("/run/csd/dnsmasq/old.conf"); ok {
		t.Fatal("not cleaned")
	}
	if err := rs.Cleanup(ctx, persist.Spec{ID: "../../etc"}); err != nil {
		t.Fatal(err)
	}
	// Internal stop does not touch store.
	if err := e.m.StopInternal(ctx, "lab1"); err != nil {
		t.Fatal(err)
	}
}

func TestManagerNoStoreNoNetlink(t *testing.T) {
	m := New(Config{Runner: systest.NewRunner(), FS: systest.NewFS(), Clock: systest.NewClock()})
	defer m.Close()
	if p := m.PathsFor("a"); p.Config != "/run/csd/dnsmasq/a.conf" || p.Leases != "/var/lib/csd/dnsmasq/a.leases" {
		t.Fatal(p)
	}
	if _, err := m.Start(context.Background(), Spec{ID: "a", Interface: "eth9", DHCP: DHCP{Enabled: true, Subnet: pf("192.0.2.0/24")}}); err != nil {
		t.Fatal(err)
	}
	if err := m.Stop(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
}

func TestHTTP(t *testing.T) {
	e := newEnv(t)
	mux := http.NewServeMux()
	e.m.Register(mux, httpx.AllowAll)
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	body, _ := json.Marshal(fullSpec())
	if rec := do("POST", Base, string(body)); rec.Code != 200 {
		t.Fatalf("post %d %s", rec.Code, rec.Body)
	}
	if rec := do("POST", Base, `{"bogus":1}`); rec.Code != 400 {
		t.Fatalf("bad body %d", rec.Code)
	}
	if rec := do("GET", Base, ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"lab1"`) {
		t.Fatalf("list %d %s", rec.Code, rec.Body)
	}
	if rec := do("GET", Base+"/lab1", ""); rec.Code != 200 {
		t.Fatalf("get %d", rec.Code)
	}
	if rec := do("GET", Base+"/lab1/leases", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Fatalf("leases %d %s", rec.Code, rec.Body)
	}
	if rec := do("GET", Base+"/zz/leases", ""); rec.Code != 404 {
		t.Fatalf("leases 404 %d", rec.Code)
	}
	if rec := do("DELETE", Base+"/lab1", ""); rec.Code != 204 {
		t.Fatalf("delete %d", rec.Code)
	}
	if rec := do("GET", Base+"/lab1", ""); rec.Code != 404 {
		t.Fatalf("get after delete %d", rec.Code)
	}
	deny := http.NewServeMux()
	e.m.Register(deny, httpx.AuthorizerFunc(func(*http.Request, string) error {
		return contracts.Errf(contracts.ErrForbidden, "no")
	}))
	rec := httptest.NewRecorder()
	deny.ServeHTTP(rec, httptest.NewRequest("GET", Base, nil))
	if rec.Code != 403 {
		t.Fatalf("deny %d", rec.Code)
	}
}
