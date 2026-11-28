package netsvc_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/nat"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
)

type env struct {
	fs  *systest.FS
	r   *systest.Runner
	nl  *systest.Netlink
	svc *netsvc.Service
}

func newEnv(t *testing.T, cfg netsvc.Config, seed func(*systest.FS)) *env {
	t.Helper()
	e := &env{fs: systest.NewFS(), r: systest.NewRunner()}
	e.nl = systest.NewNetlink(
		sys.Link{Name: "lo", Loopback: true, Addrs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
		sys.Link{Name: "eth0", Type: "device", MAC: "02:00:00:00:00:01", AdminUp: true, OperState: "up",
			Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/24")}},
		sys.Link{Name: "eth1", Type: "device", MAC: "02:00:00:00:00:02", AdminUp: true, OperState: "up",
			Addrs: []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")}},
	)
	e.nl.SetRoutes(sys.Route{Link: "eth0", Dst: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("192.0.2.1")})
	e.fs.Set("/proc/sys/net/ipv4/ip_forward", "0\n")
	if seed != nil {
		seed(e.fs)
	}
	svc, err := netsvc.New(cfg, netsvc.Deps{Runner: e.r, FS: e.fs, Netlink: e.nl, Clock: systest.NewClock()})
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	return e
}

func TestNewValidation(t *testing.T) {
	if _, err := netsvc.New(netsvc.Config{ManagementInterfaces: []string{"bad/name"}}, netsvc.Deps{FS: systest.NewFS(), Netlink: systest.NewNetlink()}); err == nil {
		t.Fatal("want invalid name error")
	}
	fs := systest.NewFS()
	fs.Set("/var/lib/csd/netsvc/services.json", "{")
	if _, err := netsvc.New(netsvc.Config{}, netsvc.Deps{FS: fs, Netlink: systest.NewNetlink()}); err == nil {
		t.Fatal("want store decode error")
	}
	fs = systest.NewFS()
	fs.Set("/var/lib/csd/netsvc/nat-state.json", "{")
	if _, err := netsvc.New(netsvc.Config{}, netsvc.Deps{FS: fs, Netlink: systest.NewNetlink(), Runner: systest.NewRunner()}); err == nil {
		t.Fatal("want nat state decode error")
	}
	// Defaults for all seams.
	if _, err := netsvc.New(netsvc.Config{StateDir: t.TempDir(), RunDir: t.TempDir()}, netsvc.Deps{}); err != nil {
		t.Fatal(err)
	}
}

func TestRefreshManagement(t *testing.T) {
	e := newEnv(t, netsvc.Config{ManagementInterfaces: []string{"wlan0"}, ListenAddrs: []netip.Addr{netip.MustParseAddr("198.51.100.1")}}, nil)
	got, err := e.svc.RefreshManagement()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"eth0", "eth1", "wlan0"}) {
		t.Fatalf("management = %v", got)
	}
	e.nl.Fail["links"] = errors.New("netlink down")
	if _, err := e.svc.RefreshManagement(); err == nil {
		t.Fatal("want error")
	}
}

func TestStartRestoresPersistentAndDropsTemporary(t *testing.T) {
	e := newEnv(t, netsvc.Config{}, nil)
	// Persistent NAT rule and a temporary one, as left by a previous run.
	if err := e.svc.Store.Put(nat.Kind, "keep", true, nat.Rule{ID: "keep", FromInterface: "eth1", To: "eth0", Masquerade: true, Persistent: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Store.Put(nat.Kind, "temp", false, nat.Rule{ID: "temp", FromInterface: "eth1", To: "eth0", Masquerade: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Store.Put("unknown-kind", "x", true, 1); err != nil {
		t.Fatal(err)
	}
	rep, err := e.svc.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rep.Management, "eth0") {
		t.Fatalf("management %v", rep.Management)
	}
	if !slices.Equal(rep.Reconcile.Restored, []string{"nat/keep"}) || !slices.Equal(rep.Reconcile.Removed, []string{"nat/temp"}) {
		t.Fatalf("reconcile %+v", rep.Reconcile)
	}
	if rep.Reconcile.Failed["unknown-kind/x"] == "" {
		t.Fatalf("unknown kind must fail: %+v", rep.Reconcile)
	}
	if _, err := e.svc.NAT.Get("keep"); err != nil {
		t.Fatalf("persistent rule not active: %v", err)
	}
	if v, _ := e.fs.Get("/proc/sys/net/ipv4/ip_forward"); strings.TrimSpace(v) != "1" {
		t.Fatalf("ip_forward = %q", v)
	}
	if !slices.ContainsFunc(e.r.CommandLines(), func(s string) bool { return strings.HasPrefix(s, "nft -f -") }) {
		t.Fatalf("nft not applied: %v", e.r.CommandLines())
	}
	e.svc.Close(context.Background())
	if v, _ := e.fs.Get("/proc/sys/net/ipv4/ip_forward"); strings.TrimSpace(v) != "0" {
		t.Fatalf("ip_forward not restored on close: %q", v)
	}
	// The persistent spec survives Close for the next start.
	if _, ok := e.svc.Store.Get(nat.Kind, "keep"); !ok {
		t.Fatal("persistent spec lost on close")
	}
}

func TestStartRevertsPendingTransaction(t *testing.T) {
	// A crash happened after 198.51.100.77/24 was added to the management
	// interface but before Confirm: the pending file holds the snapshot.
	pending := `{"id":"tx1","link":"eth0","state":"pending","before":{"link":"eth0","exists":true,"admin_up":true,` +
		`"addrs":["192.0.2.10/24"],"routes":[{"link":"eth0","dst":"0.0.0.0/0","gateway":"192.0.2.1"}]}}`
	e := newEnv(t, netsvc.Config{ManagementInterfaces: []string{"eth0"}}, func(fs *systest.FS) { fs.Set("/var/lib/csd/netsvc/iface-pending.json", pending) })
	if err := e.nl.AddrAdd("eth0", netip.MustParsePrefix("198.51.100.77/24")); err != nil {
		t.Fatal(err)
	}
	rep, err := e.svc.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Reverted != "tx1" {
		t.Fatalf("reverted = %q", rep.Reverted)
	}
	if _, ok := e.fs.Get("/var/lib/csd/netsvc/iface-pending.json"); ok {
		t.Fatal("pending file not cleared")
	}
	l, _ := e.nl.LinkByName("eth0")
	if !slices.Equal(l.Addrs, []netip.Prefix{netip.MustParsePrefix("192.0.2.10/24")}) {
		t.Fatalf("addresses not reverted: %v", l.Addrs)
	}
}

func TestStartTolerantOfNetlinkFailure(t *testing.T) {
	e := newEnv(t, netsvc.Config{ManagementInterfaces: []string{"eth0"}}, nil)
	e.nl.Fail["links"] = errors.New("down")
	rep, err := e.svc.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rep.Management, []string{"eth0"}) {
		t.Fatalf("fallback management %v", rep.Management)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = e.svc.Store.Put(nat.Kind, "k", true, nat.Rule{ID: "k", FromInterface: "eth1", To: "eth0", Masquerade: true, Persistent: true})
	if _, err := e.svc.Start(ctx); err == nil {
		t.Fatal("want context error from reconcile")
	}
}

func TestRestorersCoverRestoreOrder(t *testing.T) {
	e := newEnv(t, netsvc.Config{}, nil)
	rs := e.svc.Restorers()
	for _, k := range netsvc.RestoreOrder {
		if rs[k] == nil {
			t.Errorf("no restorer for %s", k)
		}
	}
	if len(rs) != len(netsvc.RestoreOrder) {
		t.Errorf("restorers %d vs order %d", len(rs), len(netsvc.RestoreOrder))
	}
}

func TestRegisterMountsAllEndpoints(t *testing.T) {
	e := newEnv(t, netsvc.Config{}, nil)
	mux := http.NewServeMux()
	e.svc.Register(mux, httpx.AllowAll) // panics on conflicting patterns
	tests := []struct {
		method, path string
		want         int
	}{
		{"GET", "/agent/v1/network/interfaces", 200},
		{"GET", "/agent/v1/network/transactions", 200},
		{"GET", "/agent/v1/network/tools/neighbors", 200},
		{"GET", "/agent/v1/services", 200},
		{"GET", "/agent/v1/services/dnsmasq", 200},
		{"GET", "/agent/v1/services/nat", 200},
		{"GET", "/agent/v1/services/wifiap", 200},
		{"GET", "/agent/v1/services/service-ap", 200},
		{"GET", "/agent/v1/services/wifiap/profiles", 200},
		{"GET", "/agent/v1/network/wifi/transactions", 200},
		{"GET", "/agent/v1/network/wifi/profiles", 200},
		{"GET", "/agent/v1/network/wifi/roaming", 200},
		{"GET", "/agent/v1/services/syslog/receivers", 200},
		{"GET", "/agent/v1/services/syslog/stats", 200},
		{"GET", "/agent/v1/pcap/captures", 200},
		{"GET", "/agent/v1/pcap/rings", 200},
		{"GET", "/agent/v1/pcap/limits", 200},
		{"GET", "/agent/v1/network/interfaces/nope0", 404},
	}
	for _, tt := range tests {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
		if rec.Code != tt.want {
			t.Errorf("%s %s = %d (%s)", tt.method, tt.path, rec.Code, rec.Body)
		}
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/agent/v1/services", nil))
	var body struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	// Denied by authorizer.
	deny := http.NewServeMux()
	e.svc.Register(deny, httpx.AuthorizerFunc(func(*http.Request, string) error { return errors.New("not app") }))
	rec = httptest.NewRecorder()
	deny.ServeHTTP(rec, httptest.NewRequest("GET", "/agent/v1/services", nil))
	if rec.Code != 403 {
		t.Fatalf("deny = %d", rec.Code)
	}
}
