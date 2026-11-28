package tools

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// fakeICMP answers echo requests according to mode.
type fakeICMP struct {
	v6       bool
	mu       sync.Mutex
	queue    chan []byte
	deadline time.Time
	closed   chan struct{}
	once     sync.Once
	sent     int
	// mode per seq: "reply" (default), "drop", "noise" (send garbage + wrong seq before reply)
	mode     func(seq int) string
	writeErr error
	readErr  error
}

func newFakeICMP(v6 bool) *fakeICMP {
	return &fakeICMP{v6: v6, queue: make(chan []byte, 16), closed: make(chan struct{})}
}

func (f *fakeICMP) WriteTo(b []byte, dst net.IP) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	proto := 1
	var rt icmp.Type = ipv4.ICMPTypeEchoReply
	if f.v6 {
		proto, rt = 58, ipv6.ICMPTypeEchoReply
	}
	m, err := icmp.ParseMessage(proto, b)
	if err != nil {
		return 0, err
	}
	e := m.Body.(*icmp.Echo)
	f.mu.Lock()
	f.sent++
	f.mu.Unlock()
	mode := "reply"
	if f.mode != nil {
		mode = f.mode(e.Seq)
	}
	mk := func(seq int, data []byte) []byte {
		out, _ := (&icmp.Message{Type: rt, Body: &icmp.Echo{ID: e.ID, Seq: seq, Data: data}}).Marshal(nil)
		return out
	}
	switch mode {
	case "drop":
	case "noise":
		f.queue <- []byte{0xff, 0x00}
		f.queue <- mk(e.Seq+1000, e.Data)
		f.queue <- mk(e.Seq, []byte("othernonce"))
		f.queue <- mk(e.Seq, e.Data)
	default:
		f.queue <- mk(e.Seq, e.Data)
	}
	return len(b), nil
}

func (f *fakeICMP) ReadFrom(b []byte) (int, net.IP, error) {
	if f.readErr != nil {
		return 0, nil, f.readErr
	}
	f.mu.Lock()
	dl := f.deadline
	f.mu.Unlock()
	var timer <-chan time.Time
	if !dl.IsZero() {
		timer = time.After(time.Until(dl))
	}
	select {
	case p := <-f.queue:
		return copy(b, p), net.ParseIP("192.0.2.1"), nil
	case <-timer:
		return 0, nil, os.ErrDeadlineExceeded
	case <-f.closed:
		return 0, nil, net.ErrClosed
	}
}

func (f *fakeICMP) SetReadDeadline(t time.Time) error {
	f.mu.Lock()
	f.deadline = t
	f.mu.Unlock()
	return nil
}

func (f *fakeICMP) Close() error { f.once.Do(func() { close(f.closed) }); return nil }

func pingKit(conn *fakeICMP, openErr error) *Toolkit {
	return &Toolkit{
		minInterval: time.Millisecond,
		OpenPacket: func(ctx context.Context, v6 bool, iface string) (PacketConn, error) {
			if openErr != nil {
				return nil, openErr
			}
			conn.v6 = v6
			return conn, nil
		},
		LookupIP: func(ctx context.Context, network, host string) ([]net.IP, error) {
			switch host {
			case "router.example":
				if network == "ip6" {
					return []net.IP{net.ParseIP("2001:db8::1")}, nil
				}
				return []net.IP{net.ParseIP("192.0.2.1")}, nil
			case "empty.example":
				return nil, nil
			}
			return nil, errors.New("no such host")
		},
	}
}

func TestPing(t *testing.T) {
	ms := contracts.Duration(time.Millisecond)
	tests := []struct {
		name      string
		req       PingRequest
		mode      func(int) string
		wantSent  int
		wantRecv  int
		wantErr   contracts.ErrorCode
		wantAddr  string
		wantLoss  float64
		openErr   error
		writeErr  error
		readErr   error
		emitErrAt int
	}{
		{name: "v4 all replies", req: PingRequest{Host: "192.0.2.1", Count: 3, Interval: ms}, wantSent: 3, wantRecv: 3, wantAddr: "192.0.2.1"},
		{name: "v6 by name", req: PingRequest{Host: "router.example", Count: 2, Interval: ms, IPv6: true}, wantSent: 2, wantRecv: 2, wantAddr: "2001:db8::1"},
		{name: "v4 by name default count", req: PingRequest{Host: "router.example", Interval: ms}, wantSent: 4, wantRecv: 4, wantAddr: "192.0.2.1"},
		{name: "loss", req: PingRequest{Host: "192.0.2.1", Count: 2, Interval: ms, Timeout: contracts.Duration(20 * time.Millisecond)},
			mode: func(s int) string {
				if s == 2 {
					return "drop"
				}
				return "reply"
			}, wantSent: 2, wantRecv: 1, wantLoss: 50, wantAddr: "192.0.2.1"},
		{name: "noise filtered", req: PingRequest{Host: "192.0.2.1", Count: 1}, mode: func(int) string { return "noise" }, wantSent: 1, wantRecv: 1, wantAddr: "192.0.2.1"},
		{name: "invalid host", req: PingRequest{Host: "-x"}, wantErr: contracts.ErrInvalid},
		{name: "invalid iface", req: PingRequest{Host: "192.0.2.1", Iface: "bad/if"}, wantErr: contracts.ErrInvalid},
		{name: "count too big", req: PingRequest{Host: "192.0.2.1", Count: 101}, wantErr: contracts.ErrInvalid},
		{name: "negative count", req: PingRequest{Host: "192.0.2.1", Count: -1}, wantErr: contracts.ErrInvalid},
		{name: "size too big", req: PingRequest{Host: "192.0.2.1", Size: 5000}, wantErr: contracts.ErrInvalid},
		{name: "size too small", req: PingRequest{Host: "192.0.2.1", Size: 4}, wantErr: contracts.ErrInvalid},
		{name: "unresolvable", req: PingRequest{Host: "nx.example"}, wantErr: contracts.ErrNotFound},
		{name: "no addresses", req: PingRequest{Host: "empty.example"}, wantErr: contracts.ErrNotFound},
		{name: "open fails", req: PingRequest{Host: "192.0.2.1"}, openErr: errors.New("eperm"), wantErr: contracts.ErrUnavailable},
		{name: "write fails", req: PingRequest{Host: "192.0.2.1", Count: 1}, writeErr: errors.New("enetunreach"), wantErr: contracts.ErrUnavailable},
		{name: "read fails", req: PingRequest{Host: "192.0.2.1", Count: 1}, readErr: errors.New("boom"), wantErr: contracts.ErrUnavailable, wantSent: 1},
		{name: "emit aborts", req: PingRequest{Host: "192.0.2.1", Count: 3, Interval: ms}, emitErrAt: 2, wantSent: 2, wantRecv: 2, wantErr: "emit"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn := newFakeICMP(false)
			conn.mode, conn.writeErr, conn.readErr = tc.mode, tc.writeErr, tc.readErr
			kit := pingKit(conn, tc.openErr)
			var events []PingEvent
			sum, err := kit.Ping(context.Background(), tc.req, func(ev any) error {
				events = append(events, ev.(PingEvent))
				if tc.emitErrAt > 0 && len(events) == tc.emitErrAt {
					return errors.New("emit")
				}
				return nil
			})
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("want error %s", tc.wantErr)
				}
				var ce *contracts.Error
				if errors.As(err, &ce) {
					if ce.Code != tc.wantErr {
						t.Fatalf("code = %s, want %s (%v)", ce.Code, tc.wantErr, err)
					}
				} else if err.Error() != string(tc.wantErr) {
					t.Fatalf("err = %v", err)
				}
				if sum.Sent != tc.wantSent {
					t.Fatalf("sent = %d want %d", sum.Sent, tc.wantSent)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if sum.Sent != tc.wantSent || sum.Received != tc.wantRecv || sum.Addr != tc.wantAddr || sum.LossPct != tc.wantLoss {
				t.Fatalf("summary = %+v", sum)
			}
			if len(events) != tc.wantSent {
				t.Fatalf("events = %d", len(events))
			}
			if sum.Received > 0 && (sum.MinMs > sum.AvgMs || sum.AvgMs > sum.MaxMs) {
				t.Fatalf("rtt stats inconsistent: %+v", sum)
			}
			if sum.Type != "summary" {
				t.Fatal("type")
			}
		})
	}
}

func TestPingContextCancel(t *testing.T) {
	conn := newFakeICMP(false)
	conn.mode = func(int) string { return "drop" }
	kit := pingKit(conn, nil)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(30 * time.Millisecond); cancel() }()
	_, err := kit.Ping(ctx, PingRequest{Host: "192.0.2.1", Count: 5, Timeout: contracts.Duration(5 * time.Second)}, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestPingCancelDuringInterval(t *testing.T) {
	conn := newFakeICMP(false)
	kit := pingKit(conn, nil)
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	_, err := kit.Ping(ctx, PingRequest{Host: "192.0.2.1", Count: 3, Interval: contracts.Duration(5 * time.Second)}, func(any) error {
		n++
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) || n != 1 {
		t.Fatalf("err=%v n=%d", err, n)
	}
}

func TestNormalizePingClamps(t *testing.T) {
	kit := &Toolkit{}
	_, iv, to, err := kit.normalizePing(PingRequest{Host: "192.0.2.1", Interval: contracts.Duration(time.Millisecond), Timeout: contracts.Duration(time.Hour)})
	if err != nil || iv != MinPingInterval || to != MaxPingTimeout {
		t.Fatalf("iv=%v to=%v err=%v", iv, to, err)
	}
	_, iv, to, _ = kit.normalizePing(PingRequest{Host: "192.0.2.1"})
	if iv != time.Second || to != 2*time.Second {
		t.Fatalf("defaults iv=%v to=%v", iv, to)
	}
}

func TestBuildParseEcho(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		b, err := buildEcho(v6, 7, 9, []byte("payload!"))
		if err != nil {
			t.Fatal(err)
		}
		// A request is not a reply.
		if _, ok := parseEchoReply(v6, b); ok {
			t.Fatalf("v6=%v: request parsed as reply", v6)
		}
		var rt icmp.Type = ipv4.ICMPTypeEchoReply
		if v6 {
			rt = ipv6.ICMPTypeEchoReply
		}
		rb, _ := (&icmp.Message{Type: rt, Body: &icmp.Echo{ID: 7, Seq: 9, Data: []byte("payload!")}}).Marshal(nil)
		e, ok := parseEchoReply(v6, rb)
		if !ok || e.Seq != 9 || e.ID != 7 {
			t.Fatalf("v6=%v: parse = %+v %v", v6, e, ok)
		}
	}
	if _, ok := parseEchoReply(false, []byte{1}); ok {
		t.Fatal("garbage parsed")
	}
	// Non-echo body (destination unreachable).
	du, _ := (&icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.DstUnreach{Data: make([]byte, 28)}}).Marshal(nil)
	if _, ok := parseEchoReply(false, du[:4]); ok {
		t.Fatal("short body parsed as echo")
	}
}

// fakeNetPC is a minimal net.PacketConn for netPacketConn address conversion.
type fakeNetPC struct {
	net.PacketConn
	lastDst net.Addr
	from    net.Addr
	err     error
}

func (f *fakeNetPC) WriteTo(b []byte, a net.Addr) (int, error) { f.lastDst = a; return len(b), nil }
func (f *fakeNetPC) ReadFrom(b []byte) (int, net.Addr, error) {
	if f.err != nil {
		return 0, nil, f.err
	}
	return 3, f.from, nil
}
func (f *fakeNetPC) SetReadDeadline(time.Time) error { return nil }
func (f *fakeNetPC) Close() error                    { return nil }

func TestNetPacketConn(t *testing.T) {
	ip := net.ParseIP("192.0.2.5")
	for _, udp := range []bool{false, true} {
		pc := &fakeNetPC{}
		c := &netPacketConn{pc: pc, udp: udp}
		if _, err := c.WriteTo([]byte("x"), ip); err != nil {
			t.Fatal(err)
		}
		if udp {
			if a, ok := pc.lastDst.(*net.UDPAddr); !ok || !a.IP.Equal(ip) {
				t.Fatalf("udp dst = %v", pc.lastDst)
			}
		} else if a, ok := pc.lastDst.(*net.IPAddr); !ok || !a.IP.Equal(ip) {
			t.Fatalf("ip dst = %v", pc.lastDst)
		}
	}
	for _, from := range []net.Addr{&net.UDPAddr{IP: ip}, &net.IPAddr{IP: ip}, &net.TCPAddr{IP: ip}} {
		c := &netPacketConn{pc: &fakeNetPC{from: from}}
		n, got, err := c.ReadFrom(make([]byte, 8))
		if err != nil || n != 3 {
			t.Fatal(err)
		}
		if _, tcp := from.(*net.TCPAddr); tcp != (got == nil) {
			t.Fatalf("from %T -> %v", from, got)
		}
	}
	c := &netPacketConn{pc: &fakeNetPC{err: errors.New("x")}}
	if _, _, err := c.ReadFrom(nil); err == nil {
		t.Fatal("want error")
	}
	if c.SetReadDeadline(time.Now()) != nil || c.Close() != nil {
		t.Fatal("passthrough")
	}
}

func TestOpenICMPIfaceUnsupported(t *testing.T) {
	// On non-Linux, binding is unsupported; on Linux opening a raw socket
	// needs root. Either way an error must be returned cleanly for a bogus iface.
	_, err := openICMP(context.Background(), false, "csdnope0")
	if err == nil {
		t.Skip("raw socket available (running as root?)")
	}
	if strings.TrimSpace(err.Error()) == "" {
		t.Fatal("empty error")
	}
}
