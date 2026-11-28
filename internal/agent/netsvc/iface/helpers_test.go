package iface

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func addr(s string) netip.Addr  { return netip.MustParseAddr(s) }

// fakeDHCP is a scripted DHCPClient.
type fakeDHCP struct {
	mu        sync.Mutex
	acquire   []fakeResult
	renew     []fakeResult
	acquires  int
	renews    int
	released  []string
	acquireCh chan struct{}
}

type fakeResult struct {
	l   Lease
	err error
}

func newFakeDHCP() *fakeDHCP { return &fakeDHCP{acquireCh: make(chan struct{}, 16)} }

func (f *fakeDHCP) next(q *[]fakeResult) (Lease, error) {
	if len(*q) == 0 {
		return Lease{}, errors.New("no scripted result")
	}
	r := (*q)[0]
	if len(*q) > 1 {
		*q = (*q)[1:]
	}
	return r.l, r.err
}

func (f *fakeDHCP) Acquire(ctx context.Context, iface string) (Lease, error) {
	f.mu.Lock()
	f.acquires++
	l, err := f.next(&f.acquire)
	f.mu.Unlock()
	select {
	case f.acquireCh <- struct{}{}:
	default:
	}
	return l, err
}

func (f *fakeDHCP) Renew(ctx context.Context, iface string, old Lease) (Lease, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.renews++
	return f.next(&f.renew)
}

func (f *fakeDHCP) Release(iface string, l Lease) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.released = append(f.released, iface+" "+l.Addr.String())
	return nil
}

func (f *fakeDHCP) counts() (int, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.acquires, f.renews, len(f.released)
}

type env struct {
	m     *Manager
	nl    *systest.Netlink
	fs    *systest.FS
	run   *systest.Runner
	clock *systest.Clock
	mgmt  *sys.ManagementSet
	dhcp  *fakeDHCP
	store *persist.Store
}

func testLeaseFor(ip string, now time.Time) Lease {
	return Lease{Addr: pfx(ip), Router: addr("198.51.100.1"), Duration: time.Hour, RenewAfter: 30 * time.Minute, Acquired: now}
}

func newEnv(t *testing.T) *env {
	t.Helper()
	nl := systest.NewNetlink(
		sys.Link{Index: 1, Name: "lo", Type: "device", Loopback: true, AdminUp: true, OperState: "unknown", Addrs: []netip.Prefix{pfx("127.0.0.1/8")}},
		sys.Link{Index: 2, Name: "eth0", Type: "device", MAC: "02:00:00:00:00:01", MTU: 1500, AdminUp: true, OperState: "up",
			Addrs: []netip.Prefix{pfx("192.0.2.10/24"), pfx("fe80::1/64")}},
		sys.Link{Index: 3, Name: "eth1", Type: "device", MAC: "02:00:00:00:00:02", MTU: 1500, AdminUp: true, OperState: "up"},
		sys.Link{Index: 4, Name: "wlan0", Type: "device", MAC: "02:00:00:00:00:03", MTU: 1500, OperState: "down"},
	)
	nl.SetRoutes(sys.Route{Link: "eth0", Dst: pfx("0.0.0.0/0"), Gateway: addr("192.0.2.1")})
	fs := systest.NewFS()
	fs.Symlink("/sys/class/net/eth0", "../../devices/platform/soc/3f980000.usb/usb1/1-1/1-1.1/1-1.1:1.0/net/eth0")
	fs.Symlink("/sys/class/net/eth0/device/driver", "../../../../bus/usb/drivers/smsc95xx")
	fs.Set("/sys/class/net/eth0/speed", "100\n")
	fs.Symlink("/sys/class/net/eth1", "../../devices/platform/soc/3f980000.usb/usb1/1-1/1-1.4/1-1.4:1.0/net/eth1")
	fs.Symlink("/sys/class/net/eth1/device/driver", "../../../../bus/usb/drivers/ax88179_178a")
	fs.Set("/sys/class/net/eth1/speed", "1000\n")
	fs.Symlink("/sys/class/net/wlan0", "../../devices/platform/soc/3f300000.mmcnr/mmc_host/mmc1/mmc1:0001/mmc1:0001:1/net/wlan0")
	fs.Symlink("/sys/class/net/wlan0/device/driver", "../../../../bus/sdio/drivers/brcmfmac")
	fs.MkdirAll("/sys/class/net/wlan0/wireless", 0o755)
	fs.Set("/sys/class/net/wlan0/speed", "-1\n")
	clock := systest.NewClock()
	store, err := persist.Open(fs, "/var/lib/csd/netsvc/services.json", clock)
	if err != nil {
		t.Fatal(err)
	}
	mgmt := sys.NewManagementSet("eth0")
	d := newFakeDHCP()
	e := &env{nl: nl, fs: fs, run: systest.NewRunner(), clock: clock, mgmt: mgmt, dhcp: d, store: store}
	e.m = New(Config{Netlink: nl, FS: fs, Runner: e.run, Clock: clock, Management: mgmt, DHCP: d, Store: store,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	t.Cleanup(e.m.Close)
	return e
}

// waitFor polls cond for up to 2s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func linkAddrs(t *testing.T, nl *systest.Netlink, name string) []netip.Prefix {
	t.Helper()
	l, err := nl.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return l.Addrs
}
