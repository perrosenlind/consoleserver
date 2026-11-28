package portmgr

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

type resizeConn struct {
	*fakeConn
	cols, rows int
}

func (r *resizeConn) Resize(c, w int) error { r.cols, r.rows = c, w; return nil }

func TestValidateSettingsTable(t *testing.T) {
	base := contracts.DefaultSerialSettings()
	cases := []struct {
		name string
		mod  func(*contracts.SerialSettings)
		ok   bool
	}{
		{"default", func(*contracts.SerialSettings) {}, true},
		{"baud-neg", func(s *contracts.SerialSettings) { s.Baud = -1 }, false},
		{"baud-huge", func(s *contracts.SerialSettings) { s.Baud = 30_000_000 }, false},
		{"arbitrary-baud", func(s *contracts.SerialSettings) { s.Baud = 250000 }, true},
		{"bits", func(s *contracts.SerialSettings) { s.DataBits = 4 }, false},
		{"parity", func(s *contracts.SerialSettings) { s.Parity = "x" }, false},
		{"space", func(s *contracts.SerialSettings) { s.Parity = contracts.ParitySpace }, true},
		{"stop", func(s *contracts.SerialSettings) { s.StopBits = 3 }, false},
		{"stop1.5", func(s *contracts.SerialSettings) { s.StopBits = 1.5 }, true},
		{"flow", func(s *contracts.SerialSettings) { s.Flow = "x" }, false},
		{"dtrdsr", func(s *contracts.SerialSettings) { s.Flow = contracts.FlowDTRDSR }, true}, // rejected later by serialport
	}
	for _, c := range cases {
		s := base
		c.mod(&s)
		if err := ValidateSettings(s); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if n := normalize(contracts.SerialSettings{}); n != base {
		t.Fatalf("normalize %+v", n)
	}
}

func TestAttachListKickResize(t *testing.T) {
	h := newFakeHW()
	h.present["k"] = "/dev/fake0"
	m := New(Options{Opener: h.opener, Resolver: h.resolver, ReopenEvery: time.Hour,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Lister: func() []contracts.PortInfo {
			return []contracts.PortInfo{{Key: "k", Present: true}, {Key: "z-closed", Present: true}}
		}})
	defer m.CloseAll()
	rc := &resizeConn{fakeConn: newFakeConn()}
	p, err := m.Attach("pty:1", contracts.AdapterIdentity{}, "/dev/pts/9", rc, 0)
	if err != nil {
		t.Fatal(err)
	}
	if p.Key() != "pty:1" || p.Info().Identity.Key != "pty:1" {
		t.Fatal("key")
	}
	if _, err := m.Attach("pty:1", contracts.AdapterIdentity{}, "", newFakeConn(), 0); !errors.Is(err, ErrInvalid) {
		t.Fatal("duplicate attach")
	}
	if err := p.Resize(100, 40); err != nil || rc.cols != 100 || rc.rows != 40 {
		t.Fatal("resize")
	}
	if p.Ring().Epoch() == "" {
		t.Fatal("epoch")
	}
	if _, err := m.Open("k", contracts.PortOpenRequest{RingSize: 1 << 30}); !errors.Is(err, ErrInvalid) {
		t.Fatal("ring too large accepted")
	}
	if _, err := m.Open("k", contracts.PortOpenRequest{RingSize: 4096}); err != nil {
		t.Fatal(err)
	}
	sp, _ := m.Get("k")
	if err := sp.Resize(1, 1); !errors.Is(err, ErrInvalid) {
		t.Fatal("resize on serial")
	}
	l := m.List()
	if len(l) != 3 || l[0].Key != "k" || !l[0].Open || l[2].Key != "z-closed" || l[2].Open {
		t.Fatalf("%+v", l)
	}
	// pty failure: no reopen; port stays registered but absent
	rc.rxw.CloseWithError(io.EOF)
	waitUntil(t, func() bool { return !p.Info().Present })
	if err := p.Resize(1, 1); !errors.Is(err, ErrNotPresent) {
		t.Fatal("resize absent")
	}
	if err := p.Break(time.Millisecond); !errors.Is(err, ErrNotPresent) {
		t.Fatal("break absent")
	}
	if err := p.Send(context.Background(), []byte("x")); err != nil {
		t.Fatal(err) // queued; dropped by writer since absent
	}
	// KickAll triggers immediate reopen of a gone serial port
	c := h.last()
	h.mu.Lock()
	delete(h.present, "k")
	h.mu.Unlock()
	c.rxw.CloseWithError(errors.New("EIO"))
	waitUntil(t, func() bool { return !sp.Info().Present })
	h.mu.Lock()
	h.present["k"] = "/dev/fake0"
	h.mu.Unlock()
	m.KickAll()
	waitUntil(t, func() bool { return sp.Info().Present })
	m.Kick("unknown") // no-op
	if err := m.Close("pty:1"); err != nil {
		t.Fatal(err)
	}
	<-p.Done()
	if err := p.Send(context.Background(), []byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatal("send after close")
	}
	if err := sp.Send(context.Background(), nil); err != nil {
		t.Fatal("empty send")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// fill queue then ctx-cancelled send returns ctx error
	for i := 0; i < 200; i++ {
		if err := sp.Send(ctx, []byte("y")); errors.Is(err, context.Canceled) {
			return
		}
	}
}

func TestOpenerFailure(t *testing.T) {
	m := New(Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Resolver: func(string) (string, contracts.AdapterIdentity, bool) {
			return "/dev/x", contracts.AdapterIdentity{}, true
		},
		Opener: func(string, contracts.SerialSettings) (Conn, error) { return nil, errors.New("EBUSY") }})
	if _, err := m.Open("k", contracts.PortOpenRequest{}); err == nil {
		t.Fatal("opener error swallowed")
	}
	if _, err := New(Options{}).Open("k", contracts.PortOpenRequest{}); !errors.Is(err, ErrNotFound) {
		t.Fatal("no resolver")
	}
}

func TestSubscriptionCursorAndCtx(t *testing.T) {
	r := NewRing(0)
	r.Append(contracts.AgentFrameRX, []byte("a"))
	s := r.Subscribe(1, false)
	if s.Cursor() != 1 {
		t.Fatal("cursor")
	}
	s.Next(context.Background())
	if s.Cursor() != 2 {
		t.Fatal("cursor advance")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := s.Next(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	s.Close()
	s.Close() // idempotent
	if _, err := s.Next(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(testutil.Timeout(t))
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timeout")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
