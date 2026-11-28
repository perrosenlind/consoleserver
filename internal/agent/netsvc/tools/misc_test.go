package tools

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestValidHost(t *testing.T) {
	tests := map[string]bool{
		"192.0.2.1": true, "2001:db8::1": true, "fortimanager.lab": true, "fortimanager.lab.": true,
		"a-b.example": true, "_srv.example": true, "x": true,
		"": false, "-rf": false, ".": false, "a..b": false, "-a.example": false, "a-.example": false,
		"a b": false, "a/b": false, "a;b": false, string(make([]byte, 254)): false,
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example": false, // 64-char label
	}
	for in, want := range tests {
		if got := ValidHost(in); got != want {
			t.Errorf("ValidHost(%q) = %v", in, got)
		}
	}
}

func TestClampDur(t *testing.T) {
	cases := []struct {
		in, def, lo, hi, want time.Duration
	}{
		{0, 5, 1, 10, 5}, {20, 5, 1, 10, 10}, {-3, 5, 1, 10, 1}, {7, 5, 1, 10, 7},
	}
	for _, c := range cases {
		if got := clampDur(contracts.Duration(c.in), c.def, c.lo, c.hi); got != c.want {
			t.Errorf("clamp(%v) = %v", c.in, got)
		}
	}
}

func TestResolve(t *testing.T) {
	kit := &Toolkit{LookupIP: func(ctx context.Context, network, host string) ([]net.IP, error) {
		if network != "ip4" {
			return nil, fmt.Errorf("network %s", network)
		}
		return []net.IP{net.ParseIP("192.0.2.7")}, nil
	}}
	ip, err := kit.resolve(context.Background(), "::ffff:192.0.2.1", false)
	if err != nil || ip.String() != "192.0.2.1" {
		t.Fatalf("%v %v", ip, err)
	}
	ip, err = kit.resolve(context.Background(), "h.example", false)
	if err != nil || ip.String() != "192.0.2.7" {
		t.Fatalf("%v %v", ip, err)
	}
	if _, err := kit.resolve(context.Background(), "h.example", true); err == nil {
		t.Fatal("want error")
	}
	// Defaults are wired.
	d := &Toolkit{}
	if d.lookup() == nil || d.dial() == nil || d.openPacket() == nil {
		t.Fatal("defaults")
	}
	if New(nil, nil, nil) == nil {
		t.Fatal("New")
	}
}

func TestEmitNil(t *testing.T) {
	var e Emit
	if err := e.send(1); err != nil {
		t.Fatal(err)
	}
}

func TestNeighbors(t *testing.T) {
	nl := systest.NewNetlink()
	nl.SetNeighbors(
		sys.Neighbor{Link: "eth1", IP: netip.MustParseAddr("192.0.2.20"), MAC: "02:00:00:00:00:02", State: "reachable"},
		sys.Neighbor{Link: "eth0", IP: netip.MustParseAddr("198.51.100.1"), MAC: "02:00:00:00:00:01", State: "stale"},
		sys.Neighbor{Link: "eth1", IP: netip.MustParseAddr("192.0.2.3"), State: "failed"},
	)
	kit := &Toolkit{Netlink: nl}
	all, err := kit.Neighbors("")
	if err != nil || len(all) != 3 || all[0].Link != "eth0" || all[1].IP.String() != "192.0.2.3" {
		t.Fatalf("%+v %v", all, err)
	}
	e1, _ := kit.Neighbors("eth1")
	if len(e1) != 2 {
		t.Fatal(e1)
	}
	if _, err := kit.Neighbors("../x"); err == nil {
		t.Fatal("invalid iface")
	}
	if _, err := (&Toolkit{}).Neighbors(""); err == nil {
		t.Fatal("no netlink")
	}
	if _, err := (&Toolkit{Netlink: errNetlink{}}).Neighbors(""); err == nil {
		t.Fatal("netlink error")
	}
	var many []sys.Neighbor
	for i := 0; i < MaxNeighbors+10; i++ {
		many = append(many, sys.Neighbor{Link: "eth0", IP: netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})})
	}
	nl.SetNeighbors(many...)
	capped, _ := kit.Neighbors("")
	if len(capped) != MaxNeighbors {
		t.Fatal(len(capped))
	}
}

type errNetlink struct{ sys.Netlink }

func (errNetlink) Neighbors() ([]sys.Neighbor, error) { return nil, errors.New("nl down") }

func TestTCPTest(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, ps, _ := net.SplitHostPort(ln.Addr().String())
	open, _ := strconv.Atoi(ps)
	closed, _ := strconv.Atoi(closedPort(t))
	kit := &Toolkit{}

	res, err := kit.TCPTest(context.Background(), TCPTestRequest{Host: "127.0.0.1", Port: open})
	if err != nil || !res.Open || res.Result != "open" || res.Local == "" {
		t.Fatalf("%+v %v", res, err)
	}
	res, err = kit.TCPTest(context.Background(), TCPTestRequest{Host: "127.0.0.1", Port: closed})
	if err != nil || res.Open || res.Result != "refused" {
		t.Fatalf("%+v %v", res, err)
	}

	// Fake dialers for timeout / generic error / unsupported binding.
	cases := []struct {
		name   string
		err    error
		result string
		code   contracts.ErrorCode
	}{
		{"timeout", timeoutErr{}, "timeout", ""},
		{"error", errors.New("no route"), "error", ""},
		{"unsupported", sys.ErrUnsupported, "", contracts.ErrUnavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k := &Toolkit{Dial: func(ctx context.Context, n, a, i string) (net.Conn, error) { return nil, c.err }}
			res, err := k.TCPTest(context.Background(), TCPTestRequest{Host: "192.0.2.1", Port: 22, Iface: "eth0"})
			if c.code != "" {
				var ce *contracts.Error
				if !errors.As(err, &ce) || ce.Code != c.code {
					t.Fatalf("err %v", err)
				}
				return
			}
			if err != nil || res.Result != c.result || res.Error == "" {
				t.Fatalf("%+v %v", res, err)
			}
		})
	}

	bad := []TCPTestRequest{
		{Host: "", Port: 1}, {Host: "192.0.2.1", Port: 0}, {Host: "192.0.2.1", Port: 70000},
		{Host: "192.0.2.1", Port: 1, Iface: "bad iface"},
	}
	for _, b := range bad {
		if _, err := kit.TCPTest(context.Background(), b); err == nil {
			t.Errorf("%+v: want error", b)
		}
	}
	nx := &Toolkit{LookupIP: func(context.Context, string, string) ([]net.IP, error) { return nil, errors.New("nx") }}
	if _, err := nx.TCPTest(context.Background(), TCPTestRequest{Host: "h.example", Port: 1}); err == nil {
		t.Fatal("resolve error")
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestDialDevice(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := DialDevice(context.Background(), "tcp", ln.Addr().String(), "")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	_, err = DialDevice(context.Background(), "tcp", ln.Addr().String(), "csdnope0")
	if err == nil {
		t.Fatal("binding to a non-existent device must fail")
	}
	if runtime.GOOS != "linux" && !errors.Is(err, sys.ErrUnsupported) {
		t.Fatalf("err = %v", err)
	}
}
