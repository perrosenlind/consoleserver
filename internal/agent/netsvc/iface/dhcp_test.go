package iface

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

func ack(t *testing.T, mods ...dhcpv4.Modifier) *dhcpv4.DHCPv4 {
	t.Helper()
	d, err := dhcpv4.New(mods...)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestLeaseFromACK(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	yi := func(ip string) dhcpv4.Modifier {
		return func(d *dhcpv4.DHCPv4) { d.YourIPAddr = net.ParseIP(ip) }
	}
	full := ack(t, yi("198.51.100.20"),
		dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(25, 32))),
		dhcpv4.WithOption(dhcpv4.OptRouter(net.ParseIP("198.51.100.1"))),
		dhcpv4.WithOption(dhcpv4.OptDNS(net.ParseIP("198.51.100.2"), net.ParseIP("198.51.100.3"))),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.ParseIP("198.51.100.1"))),
		dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(2*time.Hour)),
		dhcpv4.WithOption(dhcpv4.OptRenewTimeValue(30*time.Minute)),
	)
	l, err := leaseFromACK(full, now)
	if err != nil {
		t.Fatal(err)
	}
	if l.Addr != pfx("198.51.100.20/25") || l.Router != addr("198.51.100.1") || l.Server != addr("198.51.100.1") ||
		len(l.DNS) != 2 || l.Duration != 2*time.Hour || l.RenewAfter != 30*time.Minute || !l.Expiry().Equal(now.Add(2*time.Hour)) {
		t.Fatalf("bad lease %+v", l)
	}

	minimal, err := leaseFromACK(ack(t, yi("198.51.100.21")), now)
	if err != nil {
		t.Fatal(err)
	}
	if minimal.Addr.Bits() != 24 || minimal.Router.IsValid() || minimal.Duration != defaultLease || minimal.RenewAfter != defaultLease/2 {
		t.Fatalf("minimal lease %+v", minimal)
	}

	short, _ := leaseFromACK(ack(t, yi("198.51.100.22"),
		dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(5*time.Second)),
		dhcpv4.WithOption(dhcpv4.OptRenewTimeValue(time.Hour))), now)
	if short.RenewAfter != minRenewAfter {
		t.Fatalf("renew not clamped: %v", short.RenewAfter)
	}

	if _, err := leaseFromACK(nil, now); err == nil {
		t.Fatal("nil ack accepted")
	}
	if _, err := leaseFromACK(ack(t), now); err == nil {
		t.Fatal("ack without address accepted")
	}
}

func TestDHCPLifecycle(t *testing.T) {
	e := newEnv(t)
	now := e.clock.Now()
	l1 := testLeaseFor("198.51.100.20/24", now)
	l2 := testLeaseFor("198.51.100.21/24", now.Add(30*time.Minute))
	e.dhcp.acquire = []fakeResult{{l: l1}}
	e.dhcp.renew = []fakeResult{{l: l2}}

	res, err := e.m.EnableDHCP(context.Background(), "eth1", Options{})
	if err != nil || !res.Applied || res.Pending {
		t.Fatalf("enable: %+v %v", res, err)
	}
	waitFor(t, "lease applied", func() bool { return slices.Contains(linkAddrs(t, e.nl, "eth1"), l1.Addr) })
	if !e.clock.WaitForWaiters(1) {
		t.Fatal("renew timer not armed")
	}
	it, _ := e.m.Get(context.Background(), "eth1")
	if it.Owner != OwnerCSD || it.DHCP == nil || !it.DHCP.Running {
		t.Fatalf("status %+v", it)
	}
	// Enabling again is a no-op.
	if _, err := e.m.EnableDHCP(context.Background(), "eth1", Options{}); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(30 * time.Minute)
	waitFor(t, "renewed lease", func() bool {
		a := linkAddrs(t, e.nl, "eth1")
		return slices.Contains(a, l2.Addr) && !slices.Contains(a, l1.Addr)
	})
	if _, err := e.m.DisableDHCP(context.Background(), "eth1", Options{}); err != nil {
		t.Fatal(err)
	}
	if a := linkAddrs(t, e.nl, "eth1"); len(a) != 0 {
		t.Fatalf("addresses left after disable: %v", a)
	}
	if _, _, rel := e.dhcp.counts(); rel != 1 {
		t.Fatalf("release count %d", rel)
	}
	routes, _ := e.nl.Routes()
	for _, r := range routes {
		if r.Link == "eth1" {
			t.Fatalf("route left: %+v", r)
		}
	}
	if _, err := e.m.DisableDHCP(context.Background(), "eth1", Options{}); err == nil {
		t.Fatal("disable when not running should fail")
	}
}

func TestDHCPAcquireRetry(t *testing.T) {
	e := newEnv(t)
	l := testLeaseFor("198.51.100.30/24", e.clock.Now())
	e.dhcp.acquire = []fakeResult{{err: errors.New("no offer")}, {l: l}}
	if _, err := e.m.EnableDHCP(context.Background(), "eth1", Options{}); err != nil {
		t.Fatal(err)
	}
	if !e.clock.WaitForWaiters(1) {
		t.Fatal("retry not scheduled")
	}
	if st := e.m.dhcpStatus("eth1"); st == nil || st.LastError != "no offer" {
		t.Fatalf("status %+v", st)
	}
	e.clock.Advance(dhcpRetryMin)
	waitFor(t, "lease after retry", func() bool { return slices.Contains(linkAddrs(t, e.nl, "eth1"), l.Addr) })
}

func TestDHCPRenewFailureReacquires(t *testing.T) {
	e := newEnv(t)
	now := e.clock.Now()
	l := Lease{Addr: pfx("198.51.100.40/24"), Duration: 40 * time.Second, RenewAfter: 20 * time.Second, Acquired: now}
	e.dhcp.acquire = []fakeResult{{l: l}}
	e.dhcp.renew = []fakeResult{{err: errors.New("nak")}}
	if _, err := e.m.EnableDHCP(context.Background(), "eth1", Options{}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if !e.clock.WaitForWaiters(1) {
			t.Fatal("timer not armed")
		}
		e.clock.Advance(20 * time.Second)
		want := i + 1
		waitFor(t, "renew attempt", func() bool { _, r, _ := e.dhcp.counts(); return r >= want })
	}
	waitFor(t, "re-acquire", func() bool { a, _, _ := e.dhcp.counts(); return a >= 2 })
}

func TestDHCPApplyFailure(t *testing.T) {
	e := newEnv(t)
	e.nl.Fail["addr add 198.51.100.50/24"] = errors.New("EPERM")
	e.dhcp.acquire = []fakeResult{{l: testLeaseFor("198.51.100.50/24", e.clock.Now())}}
	if _, err := e.m.EnableDHCP(context.Background(), "eth1", Options{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "error recorded", func() bool {
		st := e.m.dhcpStatus("eth1")
		return st != nil && st.LastError == "EPERM"
	})
}

func TestDHCPNoClient(t *testing.T) {
	e := newEnv(t)
	e.m.dhcpc = nil
	if _, err := e.m.EnableDHCP(context.Background(), "eth1", Options{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "error", func() bool {
		st := e.m.dhcpStatus("eth1")
		return st != nil && st.LastError != ""
	})
	e.m.Close()
	if e.m.dhcpRunning("eth1") {
		t.Fatal("still running after Close")
	}
}

func TestEnableDHCPErrors(t *testing.T) {
	e := newEnv(t)
	if _, err := e.m.EnableDHCP(context.Background(), "lo", Options{}); err == nil {
		t.Fatal("dhcp on loopback accepted")
	}
	if _, err := e.m.EnableDHCP(context.Background(), "nope0", Options{}); err == nil {
		t.Fatal("missing iface accepted")
	}
	if _, err := e.m.EnableDHCP(context.Background(), "bad/name", Options{}); err == nil {
		t.Fatal("bad name accepted")
	}
	e.fs.Set("/run/dhcpcd/eth1.pid", "1")
	if _, err := e.m.EnableDHCP(context.Background(), "eth1", Options{}); err == nil {
		t.Fatal("owned iface accepted without takeover")
	}
	if _, err := e.m.DisableDHCP(context.Background(), "nope0", Options{}); err == nil {
		t.Fatal("disable on missing iface accepted")
	}
}

func TestEnableDHCPBringsLinkUp(t *testing.T) {
	e := newEnv(t)
	e.mgmt.Set()
	e.dhcp.acquire = []fakeResult{{err: errors.New("x")}}
	if _, err := e.m.EnableDHCP(context.Background(), "wlan0", Options{}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(e.nl.Ops(), "link set wlan0 up") {
		t.Fatalf("ops %v", e.nl.Ops())
	}
}
