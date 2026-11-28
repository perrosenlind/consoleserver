package sol

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/telnet"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

const (
	IAC = telnet.IAC
	SB  = telnet.SB
	SE  = telnet.SE
	CP  = telnet.OptComPort
)

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(testutil.Timeout(t))
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

func sessionS1(context.Context) (string, error) { return "s1", nil }

func startServer(t *testing.T, b Broker, c Config) (*Server, string, context.CancelFunc, chan error) {
	t.Helper()
	if c.Session == nil {
		c.Session = sessionS1
	}
	s, err := New(b, c)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	eventually(t, "listening", func() bool { return s.Addr() != nil })
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(testutil.Timeout(t)):
			t.Error("server did not stop")
		}
	})
	return s, ln.Addr().String(), cancel, done
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// readUntil reads from c until the accumulated bytes contain want.
func readUntil(t *testing.T, c net.Conn, acc *[]byte, want []byte) {
	t.Helper()
	buf := make([]byte, 1024)
	deadline := time.Now().Add(testutil.Timeout(t))
	for !bytes.Contains(*acc, want) {
		c.SetReadDeadline(deadline)
		n, err := c.Read(buf)
		*acc = append(*acc, buf[:n]...)
		if err != nil {
			t.Fatalf("waiting for %v, have %v: %v", want, *acc, err)
		}
	}
	i := bytes.Index(*acc, want)
	*acc = append([]byte(nil), (*acc)[i+len(want):]...)
}

func rxFrame(d []byte) contracts.Frame { return contracts.Frame{Dir: contracts.DirRX, Data: d} }

func TestNewValidation(t *testing.T) {
	b := newFake()
	if _, err := New(nil, Config{Session: sessionS1}); err == nil {
		t.Fatal("nil broker")
	}
	if _, err := New(b, Config{}); err == nil {
		t.Fatal("missing session")
	}
	if _, err := New(b, Config{Session: sessionS1, Protocol: "x"}); err == nil {
		t.Fatal("bad protocol")
	}
	s, err := New(b, Config{Session: sessionS1})
	if err != nil || s.c.Protocol != ProtoRaw || s.c.MaxClients != DefaultMaxClients || s.c.LockTTL != DefaultLockTTL {
		t.Fatal("defaults", err)
	}
	if s.Addr() != nil {
		t.Fatal("addr before serve")
	}
	if err := s.ListenAndServe(context.Background()); err == nil {
		t.Fatal("missing addr")
	}
	s.c.Addr = "256.0.0.1:1"
	if err := s.ListenAndServe(context.Background()); err == nil {
		t.Fatal("bad addr")
	}
}

func TestListenAndServe(t *testing.T) {
	b := newFake()
	s, _ := New(b, Config{Session: sessionS1, Addr: "127.0.0.1:0"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.ListenAndServe(ctx) }()
	eventually(t, "listening", func() bool { return s.Addr() != nil })
	c := dial(t, s.Addr().String())
	eventually(t, "attached", func() bool { return b.nsubs() == 1 })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(testutil.Timeout(t)))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("client conn not closed on shutdown")
	}
	if b.nsubs() != 0 {
		t.Fatal("subscription leaked")
	}
}

func TestRawFanOutAndTX(t *testing.T) {
	b := newFake()
	srv, addr, _, _ := startServer(t, b, Config{Protocol: ProtoRaw})
	c1 := dial(t, addr)
	c2 := dial(t, addr)
	direct, _ := b.Attach(context.Background(), "s1", contracts.Principal{ClientID: "web"}, 0, true)
	defer direct.Close()
	eventually(t, "3 attached", func() bool { return b.nsubs() == 3 && srv.Clients() == 2 })

	b.emit(rxFrame([]byte("boot\xff\r\n")))
	b.emit(contracts.Frame{Dir: contracts.DirTX, Data: []byte("not-forwarded")})
	b.emit(contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvGap}})
	b.emit(rxFrame([]byte("ok")))
	for _, c := range []net.Conn{c1, c2} {
		var acc []byte
		readUntil(t, c, &acc, []byte("boot\xff\r\nok")) // raw: no IAC escaping
	}
	select {
	case f := <-direct.Frames():
		if string(f.Data) != "boot\xff\r\n" {
			t.Fatalf("direct got %q", f.Data)
		}
	case <-time.After(time.Second):
		t.Fatal("direct subscriber starved")
	}

	c1.Write([]byte("show ver\r"))
	eventually(t, "tx", func() bool { return string(b.txBytes()) == "show ver\r" })
	b.mu.Lock()
	p := b.sent[0].Principal
	b.mu.Unlock()
	if p.Source != contracts.SourceTCP || !strings.HasPrefix(p.ClientID, "tcp-") || p.Remote == "" {
		t.Fatalf("principal %+v", p)
	}
	for _, cp := range b.clients() {
		if cp.ClientID == "web" {
			continue
		}
		if cp.Source != contracts.SourceTCP {
			t.Fatalf("attach source %v", cp.Source)
		}
	}
	// TX denied is dropped silently; connection stays up.
	b.mu.Lock()
	b.sendErr = contracts.Errf(contracts.ErrTXDenied, "readonly")
	b.mu.Unlock()
	c1.Write([]byte("x"))
	b.emit(rxFrame([]byte("still")))
	var acc []byte
	readUntil(t, c1, &acc, []byte("still"))

	// Session closed event closes the TCP conns.
	b.emit(contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvClosed}})
	c2.SetReadDeadline(time.Now().Add(testutil.Timeout(t)))
	if _, err := io.ReadAll(c2); err != nil {
		t.Fatalf("expected EOF, got %v", err)
	}
	eventually(t, "detached", func() bool { return srv.Clients() == 0 && b.nsubs() == 1 })
}

func TestMaxClients(t *testing.T) {
	b := newFake()
	srv, addr, _, _ := startServer(t, b, Config{Protocol: ProtoRaw, MaxClients: 1})
	dial(t, addr)
	eventually(t, "first", func() bool { return srv.Clients() == 1 })
	c2 := dial(t, addr)
	c2.SetReadDeadline(time.Now().Add(testutil.Timeout(t)))
	got, _ := io.ReadAll(c2)
	if !strings.Contains(string(got), "too many clients") {
		t.Fatalf("got %q", got)
	}
	if srv.Clients() != 1 || b.nsubs() != 1 {
		t.Fatal("limit not enforced")
	}
	// RFC2217 variant closes silently.
	b2 := newFake()
	srv2, addr2, _, _ := startServer(t, b2, Config{Protocol: ProtoRFC2217, MaxClients: 1})
	dial(t, addr2)
	eventually(t, "first rfc", func() bool { return srv2.Clients() == 1 })
	c3 := dial(t, addr2)
	c3.SetReadDeadline(time.Now().Add(testutil.Timeout(t)))
	if got, _ := io.ReadAll(c3); len(got) != 0 {
		t.Fatalf("rfc refused conn got %v", got)
	}
}

func TestSessionAndAttachErrors(t *testing.T) {
	b := newFake()
	srv, addr, _, _ := startServer(t, b, Config{Session: func(context.Context) (string, error) { return "", errors.New("no adapter") }})
	c := dial(t, addr)
	c.SetReadDeadline(time.Now().Add(testutil.Timeout(t)))
	if _, err := io.ReadAll(c); err != nil {
		t.Fatal(err)
	}
	eventually(t, "cleanup", func() bool { return srv.Clients() == 0 })

	b2 := newFake()
	b2.attachEr = contracts.Errf(contracts.ErrResourceLimit, "too many")
	_, addr2, _, _ := startServer(t, b2, Config{})
	c2 := dial(t, addr2)
	c2.SetReadDeadline(time.Now().Add(testutil.Timeout(t)))
	if _, err := io.ReadAll(c2); err != nil {
		t.Fatal(err)
	}
}

func TestInteractiveFlag(t *testing.T) {
	f := false
	b := &interactiveRecorder{fakeBroker: newFake()}
	_, addr, _, _ := startServer(t, b, Config{Interactive: &f})
	dial(t, addr)
	eventually(t, "attach", func() bool { return b.nsubs() == 1 })
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.interactive == nil || *b.interactive {
		t.Fatal("interactive flag not passed")
	}
}

type interactiveRecorder struct {
	*fakeBroker
	interactive *bool
}

func (r *interactiveRecorder) Attach(ctx context.Context, id string, p contracts.Principal, from uint64, inter bool) (contracts.Subscription, error) {
	r.mu.Lock()
	r.interactive = &inter
	r.mu.Unlock()
	return r.fakeBroker.Attach(ctx, id, p, from, inter)
}

// --- RFC 2217 ----------------------------------------------------------------

var hello = []byte{IAC, telnet.DO, CP, IAC, telnet.WILL, 0, IAC, telnet.DO, 0, IAC, telnet.WILL, 3, IAC, telnet.DO, 3}

func sub(payload ...byte) []byte { return telnet.Subneg(CP, payload) }

// rfcClient connects, checks the server hello, and completes negotiation.
func rfcClient(t *testing.T, addr string) (net.Conn, *[]byte) {
	t.Helper()
	c := dial(t, addr)
	acc := &[]byte{}
	readUntil(t, c, acc, hello)
	// Client agrees: WILL COM-PORT, WILL/DO BINARY, WILL/DO SGA. Only the
	// first WILL COM-PORT triggers NOTIFY-MODEMSTATE; acks produce no replies.
	c.Write([]byte{IAC, telnet.WILL, CP, IAC, telnet.DO, 0, IAC, telnet.WILL, 0, IAC, telnet.DO, 3, IAC, telnet.WILL, 3})
	return c, acc
}

func TestRFC2217NegotiationNoLoop(t *testing.T) {
	b := newFake()
	b.lines = contracts.ModemLines{CTS: true, DCD: true}
	_, addr, _, _ := startServer(t, b, Config{Protocol: ProtoRFC2217})
	c, acc := rfcClient(t, addr)
	readUntil(t, c, acc, sub(cpNotifyModem+100, modemCTS|modemDCD))
	// Repeat WILL COM-PORT: no reply, no second notify. Unknown option is refused once.
	c.Write([]byte{IAC, telnet.WILL, CP, IAC, telnet.WILL, telnet.OptEcho, IAC, telnet.DO, telnet.OptNAWS})
	readUntil(t, c, acc, []byte{IAC, telnet.DONT, telnet.OptEcho, IAC, telnet.WONT, telnet.OptNAWS})
	c.Write(sub(cpSignature))
	readUntil(t, c, acc, sub(cpSignature+100, 'c', 's', 'd'))
	if len(*acc) != 0 {
		t.Fatalf("unexpected extra bytes %v", *acc)
	}
}

func TestRFC2217BaudrateWithIACBytes(t *testing.T) {
	b := newFake()
	_, addr, _, _ := startServer(t, b, Config{Protocol: ProtoRFC2217})
	c, acc := rfcClient(t, addr)
	// 115455 = 0x0001C2FF: the 0xFF must be escaped on the wire both ways.
	req := sub(cpSetBaudrate, 0x00, 0x01, 0xC2, 0xFF)
	if !bytes.Contains(req, []byte{0xC2, 0xFF, 0xFF, IAC, SE}) {
		t.Fatalf("request not escaped: %v", req)
	}
	c.Write(req)
	readUntil(t, c, acc, []byte{IAC, SB, CP, cpSetBaudrate + 100, 0x00, 0x01, 0xC2, 0xFF, 0xFF, IAC, SE})
	b.mu.Lock()
	if b.settings.Baud != 115455 || len(b.applied) != 1 || b.acquires != 1 {
		t.Fatalf("settings %+v applied %d acquires %d", b.settings, len(b.applied), b.acquires)
	}
	b.mu.Unlock()
	// Query (0) returns current without applying.
	c.Write(sub(cpSetBaudrate, 0, 0, 0, 0))
	readUntil(t, c, acc, sub(cpSetBaudrate+100, 0x00, 0x01, 0xC2, 0xFF))
	// Same value again: no new apply.
	c.Write(sub(cpSetBaudrate, 0x00, 0x01, 0xC2, 0xFF))
	readUntil(t, c, acc, sub(cpSetBaudrate+100, 0x00, 0x01, 0xC2, 0xFF))
	b.mu.Lock()
	if len(b.applied) != 1 {
		t.Fatal("re-applied same settings")
	}
	b.mu.Unlock()
}

func TestRFC2217SettingsTable(t *testing.T) {
	b := newFake()
	_, addr, _, _ := startServer(t, b, Config{Protocol: ProtoRFC2217})
	c, acc := rfcClient(t, addr)
	cases := []struct {
		name  string
		req   []byte
		reply []byte
		check func(contracts.SerialSettings, contracts.ModemLines) bool
	}{
		{"datasize query", sub(cpSetDatasize, 0), sub(cpSetDatasize+100, 8), nil},
		{"datasize 7", sub(cpSetDatasize, 7), sub(cpSetDatasize+100, 7), func(s contracts.SerialSettings, _ contracts.ModemLines) bool { return s.DataBits == 7 }},
		{"datasize invalid", sub(cpSetDatasize, 9), sub(cpSetDatasize+100, 7), nil},
		{"parity query", sub(cpSetParity, 0), sub(cpSetParity+100, 1), nil},
		{"parity even", sub(cpSetParity, 3), sub(cpSetParity+100, 3), func(s contracts.SerialSettings, _ contracts.ModemLines) bool { return s.Parity == contracts.ParityEven }},
		{"parity space", sub(cpSetParity, 5), sub(cpSetParity+100, 5), nil},
		{"stop query", sub(cpSetStopsize, 0), sub(cpSetStopsize+100, 1), nil},
		{"stop 2", sub(cpSetStopsize, 2), sub(cpSetStopsize+100, 2), func(s contracts.SerialSettings, _ contracts.ModemLines) bool { return s.StopBits == 2 }},
		{"stop 1.5", sub(cpSetStopsize, 3), sub(cpSetStopsize+100, 3), func(s contracts.SerialSettings, _ contracts.ModemLines) bool { return s.StopBits == 1.5 }},
		{"flow query", sub(cpSetControl, 0), sub(cpSetControl+100, 1), nil},
		{"flow hw", sub(cpSetControl, 3), sub(cpSetControl+100, 3), func(s contracts.SerialSettings, _ contracts.ModemLines) bool { return s.Flow == contracts.FlowRTSCTS }},
		{"inbound query", sub(cpSetControl, 13), sub(cpSetControl+100, 16), nil},
		{"inbound xon", sub(cpSetControl, 15), sub(cpSetControl+100, 15), func(s contracts.SerialSettings, _ contracts.ModemLines) bool { return s.Flow == contracts.FlowXONXOFF }},
		{"outbound xon", sub(cpSetControl, 2), sub(cpSetControl+100, 2), nil},
		{"dsr flow", sub(cpSetControl, 19), sub(cpSetControl+100, 19), func(s contracts.SerialSettings, _ contracts.ModemLines) bool { return s.Flow == contracts.FlowDTRDSR }},
		{"dtr flow inbound", sub(cpSetControl, 18), sub(cpSetControl+100, 18), nil},
		{"dcd flow unsupported", sub(cpSetControl, 17), sub(cpSetControl+100, 19), nil},
		{"inbound none", sub(cpSetControl, 14), sub(cpSetControl+100, 14), func(s contracts.SerialSettings, _ contracts.ModemLines) bool { return s.Flow == contracts.FlowNone }},
		{"flow none", sub(cpSetControl, 1), sub(cpSetControl+100, 1), nil},
		{"dtr query", sub(cpSetControl, 7), sub(cpSetControl+100, 9), nil},
		{"dtr on", sub(cpSetControl, 8), sub(cpSetControl+100, 8), func(_ contracts.SerialSettings, l contracts.ModemLines) bool { return l.DTR }},
		{"rts query", sub(cpSetControl, 10), sub(cpSetControl+100, 12), nil},
		{"rts on", sub(cpSetControl, 11), sub(cpSetControl+100, 11), func(_ contracts.SerialSettings, l contracts.ModemLines) bool { return l.RTS }},
		{"rts off", sub(cpSetControl, 12), sub(cpSetControl+100, 12), func(_ contracts.SerialSettings, l contracts.ModemLines) bool { return !l.RTS }},
		{"dtr off", sub(cpSetControl, 9), sub(cpSetControl+100, 9), func(_ contracts.SerialSettings, l contracts.ModemLines) bool { return !l.DTR }},
		{"break query", sub(cpSetControl, 4), sub(cpSetControl+100, 6), nil},
		{"break on", sub(cpSetControl, 5), sub(cpSetControl+100, 5), nil},
		{"break query on", sub(cpSetControl, 4), sub(cpSetControl+100, 5), nil},
		{"break off", sub(cpSetControl, 6), sub(cpSetControl+100, 6), nil},
		{"control unknown", sub(cpSetControl, 99), sub(cpSetControl+100, 99), nil},
		{"suspend", sub(cpFlowSuspend), sub(cpFlowSuspend + 100), nil},
		{"resume", sub(cpFlowResume), sub(cpFlowResume + 100), nil},
		{"line mask", sub(cpSetLineMask, 0x0F), sub(cpSetLineMask+100, 0x0F), nil},
		{"modem mask", sub(cpSetModemMask, 0x30), sub(cpSetModemMask+100, 0x30), nil},
		{"purge rx", sub(cpPurgeData, 1), sub(cpPurgeData+100, 1), nil},
		{"purge default", sub(cpPurgeData), sub(cpPurgeData+100, 3), nil},
	}
	for _, tc := range cases {
		c.Write(tc.req)
		readUntil(t, c, acc, tc.reply)
		if tc.check != nil {
			b.mu.Lock()
			ok := tc.check(b.settings, b.lines)
			b.mu.Unlock()
			if !ok {
				t.Fatalf("%s: state %+v %+v", tc.name, b.settings, b.lines)
			}
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.breaks) != 1 || b.breaks[0] != breakDuration {
		t.Fatalf("breaks %v", b.breaks)
	}
	// Ignored client-sent notify, and empty COM-PORT sb, don't crash or reply.
	c.Write(append(sub(cpNotifyLine, 0), telnet.Subneg(CP, nil)...))
}

func TestRFC2217LockHeldElsewhere(t *testing.T) {
	b := newFake()
	b.holder = "web-1"
	_, addr, _, _ := startServer(t, b, Config{Protocol: ProtoRFC2217})
	c, acc := rfcClient(t, addr)
	c.Write(sub(cpSetBaudrate, 0, 0, 0x4B, 0x00)) // 19200
	readUntil(t, c, acc, sub(cpSetBaudrate+100, 0, 0, 0x25, 0x80))
	c.Write(sub(cpSetControl, 8))
	readUntil(t, c, acc, sub(cpSetControl+100, 9))
	// BREAK does not need the lock.
	c.Write(sub(cpSetControl, 5))
	readUntil(t, c, acc, sub(cpSetControl+100, 5))
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.applied) != 0 || len(b.setLines) != 0 || b.settings.Baud != 9600 {
		t.Fatal("change applied without lock")
	}
	if len(b.breaks) != 1 {
		t.Fatal("break not sent")
	}
}

func TestRFC2217ApplyErrorReportsCurrent(t *testing.T) {
	b := newFake()
	b.applyErr = contracts.Errf(contracts.ErrInvalid, "nope")
	b.stateErr = nil
	_, addr, _, _ := startServer(t, b, Config{Protocol: ProtoRFC2217})
	c, acc := rfcClient(t, addr)
	c.Write(sub(cpSetDatasize, 5))
	readUntil(t, c, acc, sub(cpSetDatasize+100, 8))
	c.Write(sub(cpSetControl, 11))
	readUntil(t, c, acc, sub(cpSetControl+100, 12))
}

func TestRFC2217DisconnectReleasesLockAndHeartbeats(t *testing.T) {
	b := newFake()
	srv, addr, _, _ := startServer(t, b, Config{Protocol: ProtoRFC2217, LockTTL: 30 * time.Millisecond})
	c, acc := rfcClient(t, addr)
	c.Write(sub(cpSetDatasize, 7))
	readUntil(t, c, acc, sub(cpSetDatasize+100, 7))
	b.mu.Lock()
	holder := b.holder
	b.mu.Unlock()
	if !strings.HasPrefix(holder, "rfc2217-") {
		t.Fatalf("holder %q", holder)
	}
	eventually(t, "heartbeats", func() bool { b.mu.Lock(); defer b.mu.Unlock(); return b.hbs >= 2 })
	c.Close()
	eventually(t, "released", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.holder == "" && b.releases == 1
	})
	eventually(t, "gone", func() bool { return srv.Clients() == 0 })
}

func TestRFC2217HeartbeatFailureDropsLock(t *testing.T) {
	b := newFake()
	b.hbErr = contracts.Errf(contracts.ErrConflict, "expired")
	_, addr, _, _ := startServer(t, b, Config{Protocol: ProtoRFC2217, LockTTL: 15 * time.Millisecond})
	c, acc := rfcClient(t, addr)
	c.Write(sub(cpSetDatasize, 6))
	readUntil(t, c, acc, sub(cpSetDatasize+100, 6))
	eventually(t, "hb attempted", func() bool { b.mu.Lock(); defer b.mu.Unlock(); return b.hbs >= 1 })
	time.Sleep(50 * time.Millisecond)
	b.mu.Lock()
	n := b.hbs
	b.mu.Unlock()
	if n != 1 {
		t.Fatalf("heartbeat kept going after failure: %d", n)
	}
	c.Close()
	time.Sleep(50 * time.Millisecond)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.releases != 0 {
		t.Fatal("released a lock it no longer held")
	}
}

func TestRFC2217DataEscaping(t *testing.T) {
	b := newFake()
	_, addr, _, _ := startServer(t, b, Config{Protocol: ProtoRFC2217})
	c, acc := rfcClient(t, addr)
	b.emit(rxFrame([]byte{'a', 0xFF, 'b'}))
	readUntil(t, c, acc, []byte{'a', 0xFF, 0xFF, 'b'})
	// TX: IAC IAC -> 0xFF; data around a command keeps order. Binary mode
	// negotiated so CR NUL passes through.
	c.Write([]byte{'x', IAC, IAC, 'y', '\r', 0, IAC, telnet.NOP, 'z'})
	eventually(t, "tx", func() bool { return bytes.Equal(b.txBytes(), []byte{'x', 0xFF, 'y', '\r', 0, 'z'}) })
	b.mu.Lock()
	src := b.sent[0].Principal.Source
	b.mu.Unlock()
	if src != contracts.SourceRFC2217 {
		t.Fatal("source", src)
	}
	// IAC BRK sends a break.
	c.Write([]byte{IAC, telnet.BRK})
	eventually(t, "brk", func() bool { b.mu.Lock(); defer b.mu.Unlock(); return len(b.breaks) == 1 })
}

func TestRFC2217NonBinaryStripsCRNUL(t *testing.T) {
	b := newFake()
	_, addr, _, _ := startServer(t, b, Config{Protocol: ProtoRFC2217})
	c := dial(t, addr)
	acc := &[]byte{}
	readUntil(t, c, acc, hello)
	// Client refuses binary.
	c.Write([]byte{IAC, telnet.WONT, 0})
	readUntil(t, c, acc, []byte{IAC, telnet.DONT, 0})
	c.Write([]byte{'a', '\r', 0, 'b'})
	eventually(t, "tx", func() bool { return string(b.txBytes()) == "a\rb" })
}

func TestServeAcceptError(t *testing.T) {
	b := newFake()
	s, _ := New(b, Config{Session: sessionS1})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ln.Close()
	if err := s.Serve(context.Background(), ln); err == nil {
		t.Fatal("want accept error")
	}
}
