package iface

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func code(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func TestNewDefaults(t *testing.T) {
	m := New(Config{Netlink: systest.NewNetlink(), FS: systest.NewFS(), Runner: systest.NewRunner()})
	if m.stateDir == "" || m.sysRoot != DefaultSysClassNet || m.runDir != "/run" || m.defaultRevert != DefaultRevertAfter || m.mgmt == nil || m.clock == nil || m.log == nil {
		t.Fatalf("defaults not applied: %+v", m)
	}
}

func TestList(t *testing.T) {
	e := newEnv(t)
	list, err := e.m.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Interface{}
	for _, it := range list {
		byName[it.Name] = it
	}
	want := map[string]Kind{"lo": KindLoopback, "eth0": KindEthernet, "eth1": KindUSBEthernet, "wlan0": KindWiFi}
	for n, k := range want {
		if byName[n].Kind != k {
			t.Errorf("%s kind %s want %s", n, byName[n].Kind, k)
		}
	}
	if !byName["eth0"].Management || byName["eth1"].Management {
		t.Fatal("management flag wrong")
	}
	if byName["eth1"].USBPath != "1-1.4" || byName["eth1"].SpeedMbps != 1000 || byName["eth1"].Driver != "ax88179_178a" {
		t.Fatalf("eth1 %+v", byName["eth1"])
	}
	if byName["eth1"].Addrs == nil {
		t.Fatal("addrs should be [] not null")
	}
	e.nl.Fail["links"] = errors.New("netlink down")
	if _, err := e.m.List(context.Background()); code(err) != contracts.ErrUnavailable {
		t.Fatalf("want unavailable, got %v", err)
	}
}

func TestGet(t *testing.T) {
	e := newEnv(t)
	if it, err := e.m.Get(context.Background(), "eth0"); err != nil || it.MAC != "02:00:00:00:00:01" {
		t.Fatalf("%+v %v", it, err)
	}
	cases := map[string]contracts.ErrorCode{"nope0": contracts.ErrNotFound, "../etc": contracts.ErrInvalid, "": contracts.ErrInvalid, "averyveryverylongname": contracts.ErrInvalid}
	for n, c := range cases {
		if _, err := e.m.Get(context.Background(), n); code(err) != c {
			t.Errorf("Get(%q) = %v want %s", n, err, c)
		}
	}
}

func TestValidateStatic(t *testing.T) {
	cases := []struct {
		name string
		req  StaticRequest
		ok   bool
	}{
		{"v4", StaticRequest{Addrs: []netip.Prefix{pfx("198.51.100.5/24")}, Gateway: addr("198.51.100.1")}, true},
		{"v6", StaticRequest{Addrs: []netip.Prefix{pfx("2001:db8::5/64")}, Gateway6: addr("2001:db8::1")}, true},
		{"dual", StaticRequest{Addrs: []netip.Prefix{pfx("198.51.100.5/24"), pfx("2001:db8::5/64")}}, true},
		{"empty", StaticRequest{}, false},
		{"too many", StaticRequest{Addrs: make([]netip.Prefix, 17)}, false},
		{"invalid prefix", StaticRequest{Addrs: []netip.Prefix{{}}}, false},
		{"unspecified", StaticRequest{Addrs: []netip.Prefix{pfx("0.0.0.0/0")}}, false},
		{"multicast", StaticRequest{Addrs: []netip.Prefix{pfx("224.0.0.1/24")}}, false},
		{"loopback", StaticRequest{Addrs: []netip.Prefix{pfx("127.0.0.2/8")}}, false},
		{"gw off-subnet", StaticRequest{Addrs: []netip.Prefix{pfx("198.51.100.5/24")}, Gateway: addr("192.0.2.1")}, false},
		{"gw v6 in v4 slot", StaticRequest{Addrs: []netip.Prefix{pfx("198.51.100.5/24")}, Gateway: addr("2001:db8::1")}, false},
		{"gw6 without v6 addr", StaticRequest{Addrs: []netip.Prefix{pfx("198.51.100.5/24")}, Gateway6: addr("2001:db8::1")}, false},
		{"gw multicast", StaticRequest{Addrs: []netip.Prefix{pfx("2001:db8::5/64")}, Gateway6: addr("ff02::1")}, false},
	}
	for _, c := range cases {
		if err := validateStatic(c.req); (err == nil) != c.ok {
			t.Errorf("%s: err=%v ok=%v", c.name, err, c.ok)
		}
	}
}

func TestSetStaticNonManagement(t *testing.T) {
	e := newEnv(t)
	e.nl.SetRoutes(
		sys.Route{Link: "eth0", Dst: pfx("0.0.0.0/0"), Gateway: addr("192.0.2.1")},
		sys.Route{Link: "eth1", Dst: pfx("0.0.0.0/0"), Gateway: addr("198.51.100.254")},
	)
	_ = e.nl.AddrAdd("eth1", pfx("198.51.100.99/24"))
	_ = e.nl.AddrAdd("eth1", pfx("fe80::2/64"))
	req := StaticRequest{Addrs: []netip.Prefix{pfx("198.51.100.5/24"), pfx("2001:db8:1::5/64")}, Gateway: addr("198.51.100.1"), Gateway6: addr("2001:db8:1::1"),
		Options: Options{Persistent: true}}
	res, err := e.m.SetStatic(context.Background(), "eth1", req)
	if err != nil || !res.Applied || res.Pending || res.Interface == nil {
		t.Fatalf("%+v %v", res, err)
	}
	got := linkAddrs(t, e.nl, "eth1")
	for _, w := range []string{"198.51.100.5/24", "2001:db8:1::5/64", "fe80::2/64"} {
		if !slices.Contains(got, pfx(w)) {
			t.Errorf("missing %s in %v", w, got)
		}
	}
	if slices.Contains(got, pfx("198.51.100.99/24")) {
		t.Error("old address not removed")
	}
	routes, _ := e.nl.Routes()
	var gws []string
	for _, r := range routes {
		if r.Link == "eth1" {
			gws = append(gws, r.Gateway.String())
		}
	}
	slices.Sort(gws)
	if strings.Join(gws, ",") != "198.51.100.1,2001:db8:1::1" {
		t.Fatalf("routes %v", gws)
	}
	sp, ok := e.store.Get(PersistKindIface, "eth1")
	if !ok || !sp.Persistent {
		t.Fatal("persistent spec not stored")
	}
	var spec IfaceSpec
	_ = json.Unmarshal(sp.Config, &spec)
	if spec.Mode != "static" || len(spec.Addrs) != 2 {
		t.Fatalf("spec %+v", spec)
	}
}

func TestSetStaticErrors(t *testing.T) {
	e := newEnv(t)
	ok := StaticRequest{Addrs: []netip.Prefix{pfx("198.51.100.5/24")}}
	if _, err := e.m.SetStatic(context.Background(), "eth1", StaticRequest{}); code(err) != contracts.ErrInvalid {
		t.Fatalf("got %v", err)
	}
	if _, err := e.m.SetStatic(context.Background(), "nope0", ok); code(err) != contracts.ErrNotFound {
		t.Fatalf("got %v", err)
	}
	e.fs.MkdirAll("/run/NetworkManager", 0o755)
	e.run.On("nmcli", systest.Output("eth1:connected\n"))
	if _, err := e.m.SetStatic(context.Background(), "eth1", ok); code(err) != contracts.ErrConflict {
		t.Fatalf("want conflict, got %v", err)
	}
	ok.Takeover = true
	if _, err := e.m.SetStatic(context.Background(), "eth1", ok); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(e.run.CommandLines(), "nmcli device set eth1 managed no") {
		t.Fatalf("no takeover command: %v", e.run.CommandLines())
	}
	e.nl.Fail["addr add 198.51.100.6/24"] = errors.New("EPERM")
	if _, err := e.m.SetStatic(context.Background(), "eth1", StaticRequest{Addrs: []netip.Prefix{pfx("198.51.100.6/24")}, Options: Options{Takeover: true}}); code(err) != contracts.ErrUnavailable {
		t.Fatalf("want unavailable, got %v", err)
	}
	if _, err := e.m.SetStatic(context.Background(), "eth1", StaticRequest{Addrs: []netip.Prefix{pfx("198.51.100.7/24")}, Options: Options{Takeover: true, RevertAfter: contracts.Duration(time.Second)}}); code(err) != contracts.ErrInvalid {
		t.Fatalf("bad revert window accepted: %v", err)
	}
}

func TestAffectsManagement(t *testing.T) {
	e := newEnv(t)
	cases := []struct {
		dev  string
		new  []netip.Prefix
		want bool
	}{
		{"eth0", nil, true},
		{"eth1", nil, false},
		{"eth1", []netip.Prefix{pfx("198.51.100.5/24")}, false},
		{"eth1", []netip.Prefix{pfx("192.0.2.77/24")}, true}, // overlaps mgmt subnet
		{"eth1", []netip.Prefix{pfx("192.0.0.0/16")}, true},
		{"eth1", []netip.Prefix{pfx("fe80::9/64")}, false}, // mgmt link-local ignored
	}
	for _, c := range cases {
		if got := e.m.affectsManagement(c.dev, c.new); got != c.want {
			t.Errorf("affects(%s,%v)=%v want %v", c.dev, c.new, got, c.want)
		}
	}
	e.mgmt.Set("eth0", "gone0")
	if e.m.affectsManagement("eth1", []netip.Prefix{pfx("198.51.100.5/24")}) {
		t.Fatal("missing mgmt link should be skipped")
	}
}

func TestSetLink(t *testing.T) {
	e := newEnv(t)
	res, err := e.m.SetLink(context.Background(), "eth1", false, Options{})
	if err != nil || res.Pending {
		t.Fatalf("%+v %v", res, err)
	}
	if l, _ := e.nl.LinkByName("eth1"); l.AdminUp {
		t.Fatal("eth1 still up")
	}
	if _, err := e.m.SetLink(context.Background(), "lo", false, Options{}); code(err) != contracts.ErrInvalid {
		t.Fatalf("loopback down accepted: %v", err)
	}
	if _, err := e.m.SetLink(context.Background(), "nope0", true, Options{}); code(err) != contracts.ErrNotFound {
		t.Fatalf("got %v", err)
	}
	if _, err := e.m.SetLink(context.Background(), "lo", true, Options{}); err != nil {
		t.Fatal(err)
	}
}

func TestVLANLifecycle(t *testing.T) {
	e := newEnv(t)
	it, err := e.m.CreateVLAN(context.Background(), VLANSpec{Parent: "eth1", ID: 10, Persistent: true})
	if err != nil {
		t.Fatal(err)
	}
	if it.Name != "eth1.10" || it.Kind != KindVLAN || it.VLANID != 10 || !it.AdminUp {
		t.Fatalf("%+v", it)
	}
	if _, ok := e.store.Get(PersistKindVLAN, "eth1.10"); !ok {
		t.Fatal("vlan not persisted")
	}
	if _, err := e.m.CreateVLAN(context.Background(), VLANSpec{Parent: "eth1", ID: 10}); code(err) != contracts.ErrConflict {
		t.Fatalf("duplicate: %v", err)
	}
	res, err := e.m.DeleteVLAN(context.Background(), "eth1.10", Options{})
	if err != nil || res.Pending || res.Interface != nil {
		t.Fatalf("%+v %v", res, err)
	}
	if _, ok := e.store.Get(PersistKindVLAN, "eth1.10"); ok {
		t.Fatal("vlan still persisted")
	}
	if _, err := e.m.DeleteVLAN(context.Background(), "eth1", Options{}); code(err) != contracts.ErrInvalid {
		t.Fatalf("delete non-vlan: %v", err)
	}
	if _, err := e.m.DeleteVLAN(context.Background(), "eth1.10", Options{}); code(err) != contracts.ErrNotFound {
		t.Fatalf("delete gone: %v", err)
	}
}

func TestCreateVLANValidation(t *testing.T) {
	e := newEnv(t)
	_ = e.nl.AddVLAN("eth1", 5, "eth1.5")
	cases := []struct {
		spec VLANSpec
		code contracts.ErrorCode
	}{
		{VLANSpec{Parent: "eth1", ID: 0}, contracts.ErrInvalid},
		{VLANSpec{Parent: "eth1", ID: 4095}, contracts.ErrInvalid},
		{VLANSpec{Parent: "bad/x", ID: 3}, contracts.ErrInvalid},
		{VLANSpec{Parent: "eth1", ID: 3, Name: "this-name-is-too-long"}, contracts.ErrInvalid},
		{VLANSpec{Parent: "nope0", ID: 3}, contracts.ErrNotFound},
		{VLANSpec{Parent: "lo", ID: 3}, contracts.ErrInvalid},
		{VLANSpec{Parent: "eth1.5", ID: 3}, contracts.ErrInvalid},
	}
	for _, c := range cases {
		if _, err := e.m.CreateVLAN(context.Background(), c.spec); code(err) != c.code {
			t.Errorf("%+v: got %v want %s", c.spec, err, c.code)
		}
	}
	e.nl.Fail["link add eth1.7"] = errors.New("EOPNOTSUPP")
	if _, err := e.m.CreateVLAN(context.Background(), VLANSpec{Parent: "eth1", ID: 7}); code(err) != contracts.ErrUnavailable {
		t.Fatalf("got %v", err)
	}
	e.nl.Fail["link set eth1.8 up"] = errors.New("EIO")
	if _, err := e.m.CreateVLAN(context.Background(), VLANSpec{Parent: "eth1", ID: 8}); code(err) != contracts.ErrUnavailable {
		t.Fatalf("got %v", err)
	}
	if _, err := e.nl.LinkByName("eth1.8"); err == nil {
		t.Fatal("half-created VLAN not removed")
	}
	if got := VLANName("eth0", 42); got != "eth0.42" {
		t.Fatal(got)
	}
}

func TestRestorers(t *testing.T) {
	e := newEnv(t)
	rs := e.m.Restorers()
	ctx := context.Background()
	vraw, _ := json.Marshal(VLANSpec{Parent: "eth1", ID: 20})
	if err := rs[PersistKindVLAN].Restore(ctx, persist.Spec{Kind: PersistKindVLAN, ID: "eth1.20", Config: vraw}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.nl.LinkByName("eth1.20"); err != nil {
		t.Fatal("vlan not restored")
	}
	// Idempotent.
	if err := rs[PersistKindVLAN].Restore(ctx, persist.Spec{Config: vraw}); err != nil {
		t.Fatal(err)
	}
	sraw, _ := json.Marshal(IfaceSpec{Name: "eth1.20", Mode: "static", Addrs: []netip.Prefix{pfx("198.51.100.9/24")}})
	if err := rs[PersistKindIface].Restore(ctx, persist.Spec{Config: sraw}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(linkAddrs(t, e.nl, "eth1.20"), pfx("198.51.100.9/24")) {
		t.Fatal("static not restored")
	}
	e.dhcp.acquire = []fakeResult{{l: testLeaseFor("198.51.100.60/24", e.clock.Now())}}
	draw, _ := json.Marshal(IfaceSpec{Name: "wlan0", Mode: "dhcp"})
	if err := rs[PersistKindIface].Restore(ctx, persist.Spec{Config: draw}); err != nil {
		t.Fatal(err)
	}
	if !e.m.dhcpRunning("wlan0") {
		t.Fatal("dhcp not restored")
	}
	bad := []json.RawMessage{
		json.RawMessage(`{`),
		mustJSON(IfaceSpec{Name: "eth1", Mode: "weird"}),
		mustJSON(IfaceSpec{Name: "nope0", Mode: "static"}),
		mustJSON(IfaceSpec{Name: "eth1", Mode: "static"}),
	}
	for _, b := range bad {
		if err := rs[PersistKindIface].Restore(ctx, persist.Spec{Config: b}); err == nil {
			t.Errorf("restore %s should fail", b)
		}
	}
	if err := rs[PersistKindVLAN].Restore(ctx, persist.Spec{Config: json.RawMessage(`[`)}); err == nil {
		t.Fatal("bad vlan json accepted")
	}
	if err := rs[PersistKindIface].Cleanup(ctx, persist.Spec{}); err != nil {
		t.Fatal(err)
	}
}

func mustJSON(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

func TestDisableDHCPDeletesPersisted(t *testing.T) {
	e := newEnv(t)
	e.dhcp.acquire = []fakeResult{{err: errors.New("x")}}
	if _, err := e.m.EnableDHCP(context.Background(), "eth1", Options{Persistent: true}); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.store.Get(PersistKindIface, "eth1"); !ok {
		t.Fatal("not persisted")
	}
	if _, err := e.m.DisableDHCP(context.Background(), "eth1", Options{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.store.Get(PersistKindIface, "eth1"); ok {
		t.Fatal("still persisted")
	}
}

func TestResolveManagement(t *testing.T) {
	links := []sys.Link{
		{Name: "lo", Loopback: true, Addrs: []netip.Prefix{pfx("127.0.0.1/8")}},
		{Name: "eth0", Addrs: []netip.Prefix{pfx("192.0.2.10/24")}},
		{Name: "eth1", Addrs: []netip.Prefix{pfx("198.51.100.5/24")}},
		{Name: "wlan0"},
	}
	routes := []sys.Route{
		{Link: "wlan0", Dst: pfx("0.0.0.0/0")},
		{Link: "eth1", Dst: pfx("198.51.100.0/24")},
		{Link: "", Dst: pfx("::/0")},
	}
	cases := []struct {
		listen []netip.Addr
		want   string
	}{
		{[]netip.Addr{addr("192.0.2.10")}, "eth0,wlan0"},
		{[]netip.Addr{addr("127.0.0.1")}, "wlan0"},
		{[]netip.Addr{addr("0.0.0.0")}, "eth0,eth1,wlan0"},
		{[]netip.Addr{addr("::ffff:198.51.100.5")}, "eth1,wlan0"},
		{nil, "wlan0"},
	}
	for _, c := range cases {
		if got := strings.Join(ResolveManagement(links, routes, c.listen), ","); got != c.want {
			t.Errorf("listen %v: got %q want %q", c.listen, got, c.want)
		}
	}
}
