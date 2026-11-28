package backend_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/backend"
	"github.com/perrosenlind/consoleserver/internal/broker/backend/fake"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

type sink struct {
	mu     sync.Mutex
	rx     []byte
	events []contracts.SessionEvent
	states []contracts.SessionState
}

func (s *sink) RX(_ int64, d []byte) { s.mu.Lock(); s.rx = append(s.rx, d...); s.mu.Unlock() }
func (s *sink) Event(e contracts.SessionEvent) {
	s.mu.Lock()
	s.events = append(s.events, e)
	s.mu.Unlock()
}
func (s *sink) State(st contracts.SessionState) {
	s.mu.Lock()
	s.states = append(s.states, st)
	s.mu.Unlock()
}
func (s *sink) RXString() string { s.mu.Lock(); defer s.mu.Unlock(); return string(s.rx) }
func (s *sink) has(t contracts.SessionEventType, reason string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.events {
		if e.Type == t && (reason == "" || e.Data["reason"] == reason) {
			return true
		}
	}
	return false
}
func (s *sink) lastState() contracts.SessionState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.states) == 0 {
		return ""
	}
	return s.states[len(s.states)-1]
}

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

func start(t *testing.T, fb *fake.Backend, key string, o backend.PortEndpointOptions) (*backend.PortEndpoint, *sink, context.CancelFunc, chan error) {
	t.Helper()
	o.MinBackoff = 5 * time.Millisecond
	o.MaxBackoff = 20 * time.Millisecond
	ep := backend.NewPortEndpoint(fb, key, o)
	s := &sink{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ep.Run(ctx, s) }()
	t.Cleanup(func() { cancel(); <-done })
	return ep, s, cancel, done
}

func TestPortEndpointResumeAfterReconnect(t *testing.T) {
	fb := fake.New()
	fb.AddPort("k")
	fb.OpenPort(context.Background(), "k", contracts.PortOpenRequest{})
	fb.InjectRX("k", []byte("old"))
	var cursor uint64
	var mu sync.Mutex
	ep, s, _, _ := start(t, fb, "k", backend.PortEndpointOptions{StartSeq: 1, OnCursor: func(v uint64) { mu.Lock(); cursor = v; mu.Unlock() }})
	fb.InjectRX("k", []byte("a"))
	eventually(t, "a", func() bool { return s.RXString() == "a" })
	if s.lastState() != contracts.SessionActive {
		t.Fatal("not active")
	}
	// Broker↔agent connection drops; output produced meanwhile must arrive once.
	fb.SetDown(true)
	eventually(t, "agent lost", func() bool { return s.has(contracts.EvDeviceGone, "agent_unreachable") })
	if s.lastState() != contracts.SessionDegraded {
		t.Fatal("not degraded")
	}
	if err := ep.Write(context.Background(), []byte("x")); err == nil {
		t.Fatal("write while disconnected should fail")
	}
	fb.SetDown(false)
	fb.InjectRX("k", []byte("b"))
	fb.InjectRX("k", []byte("c"))
	eventually(t, "resume", func() bool { return s.RXString() == "abc" })
	if !s.has(contracts.EvDeviceBack, "agent_reconnected") {
		t.Fatal("no back event")
	}
	mu.Lock()
	if cursor != 4 {
		t.Fatalf("cursor %d", cursor)
	}
	mu.Unlock()
	// Drop without down: transparent resume.
	fb.DropStreams()
	fb.InjectRX("k", []byte("d"))
	eventually(t, "d", func() bool { return s.RXString() == "abcd" })
	if ep.LastSeq() != 5 || ep.Key() != "k" {
		t.Fatalf("last %d", ep.LastSeq())
	}
}

func TestPortEndpointGapGoneBackAndTX(t *testing.T) {
	fb := fake.New()
	fb.AddPort("k")
	fb.OpenPort(context.Background(), "k", contracts.PortOpenRequest{})
	ep, s, _, _ := start(t, fb, "k", backend.PortEndpointOptions{})
	eventually(t, "connected", func() bool { return fb.StreamCount("k") == 1 })
	fb.InjectGap("k", 9)
	fb.Unplug("k")
	eventually(t, "gone", func() bool { return s.has(contracts.EvDeviceGone, "") && s.lastState() == contracts.SessionDegraded })
	fb.Replug("k")
	eventually(t, "back", func() bool { return s.has(contracts.EvDeviceBack, "") && s.lastState() == contracts.SessionActive })
	if !s.has(contracts.EvGap, "agent_gap") {
		t.Fatal("no gap")
	}
	if err := ep.Write(context.Background(), []byte("hi")); err != nil {
		t.Fatal(err)
	}
	if string(fb.TX("k")) != "hi" {
		t.Fatal("tx not written")
	}
	// TX echo must not appear as RX.
	time.Sleep(20 * time.Millisecond)
	if s.RXString() != "" {
		t.Fatalf("echo leaked into rx: %q", s.RXString())
	}
}

func TestPortEndpointReopenAfterAgentRestart(t *testing.T) {
	fb := fake.New()
	fb.AddPort("k")
	fb.OpenPort(context.Background(), "k", contracts.PortOpenRequest{})
	for i := 0; i < 5; i++ {
		fb.InjectRX("k", []byte("x"))
	}
	reopen := func(ctx context.Context) (contracts.PortInfo, error) {
		return fb.OpenPort(ctx, "k", contracts.PortOpenRequest{})
	}
	_, s, _, _ := start(t, fb, "k", backend.PortEndpointOptions{StartSeq: 5, Reopen: reopen})
	eventually(t, "connected", func() bool { return fb.StreamCount("k") == 1 })
	fb.Restart()
	eventually(t, "reopened", func() bool { return fb.StreamCount("k") == 1 })
	fb.InjectRX("k", []byte("new"))
	eventually(t, "new data after restart", func() bool { return s.RXString() == "new" })
	if !s.has(contracts.EvGap, backend.ReasonAgentRestarted) {
		t.Fatal("no restart gap")
	}
}

func TestPortEndpointPTYTerminatesWithoutReopen(t *testing.T) {
	fb := fake.New()
	info, _ := fb.OpenPTY(context.Background(), contracts.PTYOpenRequest{Cols: 80, Rows: 24})
	ep, _, _, done := start(t, fb, info.Key, backend.PortEndpointOptions{})
	eventually(t, "connected", func() bool { return fb.StreamCount(info.Key) == 1 })
	if err := ep.Resize(context.Background(), 100, 40); err != nil {
		t.Fatal(err)
	}
	if c, r := fb.PTYSize(info.Key); c != 100 || r != 40 {
		t.Fatal("resize not forwarded")
	}
	ctx := context.Background()
	for _, err := range []error{
		ep.ApplySettings(ctx, contracts.DefaultSerialSettings()),
		ep.SetLines(ctx, contracts.ModemLines{}),
		ep.SendBreak(ctx, time.Millisecond),
	} {
		var ce *contracts.Error
		if !errors.As(err, &ce) || !strings.Contains(ce.Message, "not supported") {
			t.Fatalf("want unsupported, got %v", err)
		}
	}
	fb.Restart() // pty disappears with the agent
	select {
	case err := <-done:
		done <- err // let cleanup receive
		if err == nil {
			t.Fatal("expected terminal error")
		}
	case <-time.After(testutil.Timeout(t)):
		t.Fatal("pty endpoint did not terminate")
	}
}

func TestPortEndpointControls(t *testing.T) {
	fb := fake.New()
	fb.AddPort("k")
	fb.OpenPort(context.Background(), "k", contracts.PortOpenRequest{})
	ep := backend.NewPortEndpoint(fb, "k", backend.PortEndpointOptions{Settings: contracts.DefaultSerialSettings()})
	ctx := context.Background()
	s := contracts.SerialSettings{Baud: 115200, DataBits: 8, Parity: contracts.ParityNone, StopBits: 1, Flow: contracts.FlowNone}
	if err := ep.ApplySettings(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := ep.ApplySettings(ctx, contracts.SerialSettings{}); err == nil {
		t.Fatal("invalid settings accepted")
	}
	if err := ep.SetLines(ctx, contracts.ModemLines{DTR: true}); err != nil {
		t.Fatal(err)
	}
	if err := ep.SendBreak(ctx, 250*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	gs, gl := ep.Settings()
	if gs.Baud != 115200 || !gl.DTR {
		t.Fatal("settings not tracked", gs, gl)
	}
	if len(fb.Breaks("k")) != 1 {
		t.Fatal("break not sent")
	}
	if err := ep.Resize(ctx, 1, 1); err != nil {
		t.Fatal("serial resize should be no-op")
	}
	if err := ep.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if info, _ := fb.Info("k"); info.Open {
		t.Fatal("port not closed")
	}
	fb.SetDown(true)
	if err := ep.SetLines(ctx, contracts.ModemLines{}); err == nil {
		t.Fatal("want error while agent down")
	}
	// Run after Close exits promptly.
	fb.SetDown(false)
	fb.OpenPort(ctx, "k", contracts.PortOpenRequest{})
	c2, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := ep.Run(c2, &sink{}); err != nil {
		t.Fatal(err)
	}
	if c2.Err() != nil {
		t.Fatal("run did not exit after close")
	}
}

func TestErrorHelpers(t *testing.T) {
	var ce *contracts.Error
	if !errors.As(backend.Unsupported("x"), &ce) || ce.Code != contracts.ErrInvalid {
		t.Fatal("unsupported")
	}
	if !errors.As(backend.Unavailable("x"), &ce) || ce.Code != contracts.ErrUnavailable {
		t.Fatal("unavailable")
	}
}
