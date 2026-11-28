package portmgr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/wire"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

type fakeHW struct {
	mu      sync.Mutex
	present map[string]string // key -> dev
	conns   []*fakeConn
	opens   map[string]int
	lastSet contracts.SerialSettings
}

func newFakeHW() *fakeHW {
	return &fakeHW{present: map[string]string{}, opens: map[string]int{}}
}

func (h *fakeHW) resolver(key string) (string, contracts.AdapterIdentity, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	d, ok := h.present[key]
	return d, contracts.AdapterIdentity{Key: key}, ok
}

func (h *fakeHW) opener(dev string, s contracts.SerialSettings) (Conn, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	found := false
	for _, d := range h.present {
		if d == dev {
			found = true
		}
	}
	if !found {
		return nil, syscall.ENOENT
	}
	c := newFakeConn()
	c.settings = s
	h.conns = append(h.conns, c)
	h.opens[dev]++
	h.lastSet = s
	return c, nil
}

func (h *fakeHW) last() *fakeConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conns[len(h.conns)-1]
}

func newMgr(h *fakeHW) *Manager {
	return New(Options{
		Opener: h.opener, Resolver: h.resolver, ReopenEvery: 20 * time.Millisecond,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
}

func collect(t *testing.T, s *Subscription, until func([]wire.Frame) bool) []wire.Frame {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var all []wire.Frame
	for !until(all) {
		fs, err := s.Next(ctx)
		if err != nil {
			t.Fatalf("next: %v (have %d frames)", err, len(all))
		}
		all = append(all, fs...)
	}
	return all
}

func payloadOf(fs []wire.Frame, typ byte) []byte {
	var b []byte
	for _, f := range fs {
		if f.Type == typ {
			b = append(b, f.Payload...)
		}
	}
	return b
}

func TestOpenRXAndInfo(t *testing.T) {
	h := newFakeHW()
	h.present["usb-serial:0403:6001:FT000001"] = "/dev/fake0"
	m := newMgr(h)
	defer m.CloseAll()
	key := "usb-serial:0403:6001:FT000001"
	pi, err := m.Open(key, contracts.PortOpenRequest{Settings: contracts.SerialSettings{Baud: 115200}})
	if err != nil {
		t.Fatal(err)
	}
	if !pi.Open || !pi.Present || pi.Settings.Baud != 115200 || pi.Settings.DataBits != 8 {
		t.Fatalf("info %+v", pi)
	}
	p, _ := m.Get(key)
	s := p.Ring().Subscribe(0, false)
	defer s.Close()
	c := h.last()
	go func() { _, _ = c.rxw.Write([]byte("hello ")); _, _ = c.rxw.Write([]byte("world")) }()
	fs := collect(t, s, func(f []wire.Frame) bool { return len(payloadOf(f, contracts.AgentFrameRX)) >= 11 })
	if string(payloadOf(fs, contracts.AgentFrameRX)) != "hello world" {
		t.Fatalf("rx %q", payloadOf(fs, contracts.AgentFrameRX))
	}
	if p.Info().RXBytes != 11 {
		t.Fatal("rx counter")
	}
	// idempotent open
	if _, err := m.Open(key, contracts.PortOpenRequest{}); err != nil {
		t.Fatal(err)
	}
	if h.opens["/dev/fake0"] != 1 {
		t.Fatal("reopened on idempotent open")
	}
}

func TestOpenValidation(t *testing.T) {
	h := newFakeHW()
	m := newMgr(h)
	defer m.CloseAll()
	if _, err := m.Open("nope", contracts.PortOpenRequest{}); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := m.Open("k", contracts.PortOpenRequest{Settings: contracts.SerialSettings{Baud: 9600, DataBits: 9}}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := m.Open("k", contracts.PortOpenRequest{Settings: contracts.SerialSettings{Parity: "weird"}}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

// TX from many concurrent senders on one stream is applied in arrival order
// and echoed in the same order.
func TestTXOrderingAndEcho(t *testing.T) {
	h := newFakeHW()
	h.present["k"] = "/dev/fake0"
	m := newMgr(h)
	defer m.CloseAll()
	if _, err := m.Open("k", contracts.PortOpenRequest{}); err != nil {
		t.Fatal(err)
	}
	p, _ := m.Get("k")
	c := h.last()
	c.writeDly = 100 * time.Microsecond
	s := p.Ring().Subscribe(0, true)
	defer s.Close()

	var want bytes.Buffer
	ctx := context.Background()
	for i := 0; i < 300; i++ {
		msg := []byte(fmt.Sprintf("<%03d>", i))
		want.Write(msg)
		if err := p.Send(ctx, msg); err != nil {
			t.Fatal(err)
		}
	}
	fs := collect(t, s, func(f []wire.Frame) bool { return len(payloadOf(f, contracts.AgentFrameTXEcho)) >= want.Len() })
	if !bytes.Equal(payloadOf(fs, contracts.AgentFrameTXEcho), want.Bytes()) {
		t.Fatal("echo order mismatch")
	}
	if !bytes.Equal(c.txBytes(), want.Bytes()) {
		t.Fatal("device order mismatch")
	}
	if p.Info().TXBytes != uint64(want.Len()) {
		t.Fatal("tx counter")
	}
	// echo seqs interleave monotonically with RX in the same ring
	for i := 1; i < len(fs); i++ {
		if fs[i].Seq != fs[i-1].Seq+1 {
			t.Fatal("seq not contiguous")
		}
	}
	if err := p.Send(ctx, make([]byte, 1<<20)); !errors.Is(err, ErrInvalid) {
		t.Fatal("oversize tx accepted")
	}
}

// Device disappears: PortGone frame, ring kept; reappears under a different
// node: reopened with the same settings, PortBack frame.
func TestGoneAndBack(t *testing.T) {
	h := newFakeHW()
	h.present["k"] = "/dev/fake0"
	var evMu sync.Mutex
	var evs []string
	m := New(Options{Opener: h.opener, Resolver: h.resolver, ReopenEvery: 20 * time.Millisecond,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		OnEvent: func(typ, key string, _ map[string]any) {
			evMu.Lock()
			evs = append(evs, typ)
			evMu.Unlock()
		}})
	defer m.CloseAll()
	set := contracts.SerialSettings{Baud: 57600, DataBits: 7, Parity: contracts.ParityEven, StopBits: 2, Flow: contracts.FlowRTSCTS}
	if _, err := m.Open("k", contracts.PortOpenRequest{Settings: set}); err != nil {
		t.Fatal(err)
	}
	p, _ := m.Get("k")
	s := p.Ring().Subscribe(0, false)
	defer s.Close()
	c1 := h.last()
	_, _ = c1.rxw.Write([]byte("before"))

	h.mu.Lock()
	delete(h.present, "k")
	h.mu.Unlock()
	c1.rxw.CloseWithError(syscall.ENODEV)

	fs := collect(t, s, func(f []wire.Frame) bool {
		return len(f) > 0 && f[len(f)-1].Type == contracts.AgentFramePortGone
	})
	if p.Info().Present {
		t.Fatal("still present")
	}
	if err := p.SetLines(true, true); !errors.Is(err, ErrNotPresent) {
		t.Fatal("lines on absent port", err)
	}
	h.mu.Lock()
	h.present["k"] = "/dev/fake1"
	h.mu.Unlock()
	m.Kick("k")
	fs = append(fs, collect(t, s, func(f []wire.Frame) bool {
		return len(f) > 0 && f[len(f)-1].Type == contracts.AgentFramePortBack
	})...)
	if string(fs[len(fs)-1].Payload) != "/dev/fake1" {
		t.Fatalf("port back payload %q", fs[len(fs)-1].Payload)
	}
	h.mu.Lock()
	if h.lastSet != set {
		t.Fatalf("reopen settings %+v", h.lastSet)
	}
	h.mu.Unlock()
	c2 := h.last()
	go func() { _, _ = c2.rxw.Write([]byte("after")) }()
	fs = append(fs, collect(t, s, func(f []wire.Frame) bool { return len(payloadOf(f, contracts.AgentFrameRX)) >= 5 })...)
	if got := string(payloadOf(fs, contracts.AgentFrameRX)); got != "beforeafter" {
		t.Fatalf("rx %q", got)
	}
	pi := p.Info()
	if !pi.Present || pi.DevNode != "/dev/fake1" {
		t.Fatalf("%+v", pi)
	}
	// late subscriber replays everything including gone/back markers
	s2 := p.Ring().Subscribe(1, false)
	defer s2.Close()
	all, _ := s2.Next(context.Background())
	var types []byte
	for _, f := range all {
		types = append(types, f.Type)
	}
	if !bytes.Equal(types, []byte{1, 3, 4, 1}) {
		t.Fatalf("types %v", types)
	}
	evMu.Lock()
	if len(evs) != 2 || evs[0] != "port.gone" || evs[1] != "port.back" {
		t.Fatalf("events %v", evs)
	}
	evMu.Unlock()
}

func TestCloseEndsSubscribersAndControls(t *testing.T) {
	h := newFakeHW()
	h.present["k"] = "/dev/fake0"
	m := newMgr(h)
	if _, err := m.Open("k", contracts.PortOpenRequest{}); err != nil {
		t.Fatal(err)
	}
	p, _ := m.Get("k")
	if err := p.SetLines(true, false); err != nil {
		t.Fatal(err)
	}
	if l := p.Info().Lines; !l.DTR || l.RTS || !l.CTS {
		t.Fatalf("lines %+v", l)
	}
	if err := p.Break(250 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := p.Break(time.Minute); !errors.Is(err, ErrInvalid) {
		t.Fatal("long break accepted")
	}
	if err := p.ApplySettings(contracts.SerialSettings{Baud: 38400}); err != nil {
		t.Fatal(err)
	}
	if h.last().settings.Baud != 38400 {
		t.Fatal("settings not applied")
	}
	s := p.Ring().Subscribe(0, true)
	done := make(chan error, 1)
	go func() {
		for {
			if _, err := s.Next(context.Background()); err != nil {
				done <- err
				return
			}
		}
	}()
	if err := m.Close("k"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(testutil.Timeout(t)):
		t.Fatal("subscriber not closed")
	}
	if _, err := m.Get("k"); !errors.Is(err, ErrNotOpen) {
		t.Fatal(err)
	}
	if err := m.Close("k"); !errors.Is(err, ErrNotOpen) {
		t.Fatal(err)
	}
}

// RX reader keeps pumping even while no subscriber consumes and TX is stuck.
func TestReaderNeverBlocksOnConsumers(t *testing.T) {
	h := newFakeHW()
	h.present["k"] = "/dev/fake0"
	m := New(Options{Opener: h.opener, Resolver: h.resolver, RingSize: 4096,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	defer m.CloseAll()
	if _, err := m.Open("k", contracts.PortOpenRequest{}); err != nil {
		t.Fatal(err)
	}
	p, _ := m.Get("k")
	idle := p.Ring().Subscribe(0, true) // never read
	defer idle.Close()
	c := h.last()
	chunk := bytes.Repeat([]byte("x"), 512)
	done := make(chan struct{})
	go func() {
		for i := 0; i < 2000; i++ {
			_, _ = c.rxw.Write(chunk)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(testutil.Timeout(t)):
		t.Fatal("reader blocked")
	}
	fs, _ := idle.Next(context.Background())
	if fs[0].Type != contracts.AgentFrameGap {
		t.Fatal("expected gap")
	}
}
