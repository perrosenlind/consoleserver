package iface

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
)

// TestServiceDefaultRouteKeepsManagementDefault guards against the kernel's
// route-replace semantics (keyed on dst+metric, not interface): a default
// route installed for a non-management interface must never replace the
// management default route.
func TestServiceDefaultRouteKeepsManagementDefault(t *testing.T) {
	mgmtDefault := sys.Route{Link: "eth0", Dst: pfx("0.0.0.0/0"), Gateway: addr("192.0.2.1")}
	hasMgmtDefault := func(e *env) bool {
		rs, _ := e.nl.Routes()
		return slices.Contains(rs, mgmtDefault)
	}
	t.Run("dhcp lease", func(t *testing.T) {
		e := newEnv(t)
		e.dhcp.acquire = []fakeResult{{l: testLeaseFor("198.51.100.20/24", e.clock.Now())}}
		if _, err := e.m.EnableDHCP(context.Background(), "eth1", Options{}); err != nil {
			t.Fatal(err)
		}
		want := sys.Route{Link: "eth1", Dst: pfx("0.0.0.0/0"), Gateway: addr("198.51.100.1"), Metric: NonManagementMetricBase + 3}
		waitFor(t, "lease route", func() bool {
			rs, _ := e.nl.Routes()
			return slices.Contains(rs, want)
		})
		if !hasMgmtDefault(e) {
			t.Fatal("management default route replaced by DHCP lease on eth1")
		}
		if _, err := e.m.DisableDHCP(context.Background(), "eth1", Options{}); err != nil {
			t.Fatal(err)
		}
		if !hasMgmtDefault(e) {
			t.Fatal("management default route removed by DHCP release on eth1")
		}
	})
	t.Run("static gateway", func(t *testing.T) {
		e := newEnv(t)
		req := StaticRequest{Addrs: []netip.Prefix{pfx("198.51.100.5/24")}, Gateway: addr("198.51.100.1")}
		if _, err := e.m.SetStatic(context.Background(), "eth1", req); err != nil {
			t.Fatal(err)
		}
		if !hasMgmtDefault(e) {
			t.Fatal("management default route replaced by static gateway on eth1")
		}
	})
	t.Run("management uses metric 0", func(t *testing.T) {
		e := newEnv(t)
		if r := e.m.defaultRoute("eth0", pfx("0.0.0.0/0"), addr("192.0.2.1")); r.Metric != 0 {
			t.Fatalf("metric %d", r.Metric)
		}
		if r := e.m.defaultRoute("missing0", pfx("0.0.0.0/0"), addr("192.0.2.1")); r.Metric != NonManagementMetricBase {
			t.Fatalf("metric %d", r.Metric)
		}
	})
}
