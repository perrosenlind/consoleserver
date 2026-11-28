package session

import (
	"context"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/backend"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

// After an agent restart the port must be reopened with the settings and
// lines currently in effect, not the ones from session open time.
func TestReopenUsesCurrentSettings(t *testing.T) {
	e := newEnv(t, nil)
	s := e.open(t)
	p := web("a")
	e.m.AcquireConfigLock(ctxb, s.ID, p, 0)
	st := contracts.SerialSettings{Baud: 115200, DataBits: 7, Parity: contracts.ParityEven, StopBits: 2, Flow: contracts.FlowRTSCTS}
	if err := e.m.ApplySettings(ctxb, s.ID, st, p); err != nil {
		t.Fatal(err)
	}
	if err := e.m.SetLines(ctxb, s.ID, contracts.ModemLines{DTR: true, RTS: true}, p); err != nil {
		t.Fatal(err)
	}
	e.fb.Restart()
	eventually(t, "reopened", func() bool {
		info, _ := e.fb.Info(adapter)
		return info.Open && e.fb.StreamCount(adapter) == 1
	})
	info, _ := e.fb.Info(adapter)
	if info.Settings != st {
		t.Fatalf("reopened with %+v, want %+v", info.Settings, st)
	}
	if !info.Lines.DTR || !info.Lines.RTS {
		t.Fatalf("lines not restored: %+v", info.Lines)
	}
}

// A slow network dial must not block serial opens, and a dial that finishes
// after the session limit was reached (or after Shutdown) is refused and its
// endpoint closed.
func TestSlowDialDoesNotBlockSerialAndIsRefusedLate(t *testing.T) {
	release := make(chan struct{})
	ep := newNetEP()
	e := newEnv(t, func(c *Config) {
		c.MaxSessions = 1
		c.NetDial = func(ctx context.Context, req contracts.OpenSessionRequest) (backend.Endpoint, error) {
			<-release
			return ep, nil
		}
	})
	errc := make(chan error, 1)
	go func() {
		_, err := e.m.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindSSH, Target: "192.0.2.20"})
		errc <- err
	}()
	time.Sleep(20 * time.Millisecond) // dial in progress
	done := make(chan struct{})
	go func() { e.open(t); close(done) }()
	select {
	case <-done:
	case <-time.After(testutil.Timeout(t)):
		t.Fatal("serial open blocked behind a network dial")
	}
	close(release)
	if err := <-errc; code(err) != contracts.ErrResourceLimit {
		t.Fatalf("late dial: %v", err)
	}
	ep.mu.Lock()
	closed := ep.closed
	ep.mu.Unlock()
	if !closed {
		t.Fatal("refused endpoint not closed")
	}
}

func TestDialFinishingAfterShutdown(t *testing.T) {
	ep := newNetEP()
	var m *Manager
	e := newEnv(t, func(c *Config) {
		c.NetDial = func(ctx context.Context, req contracts.OpenSessionRequest) (backend.Endpoint, error) {
			m.Shutdown(ctxb)
			return ep, nil
		}
	})
	m = e.m
	if _, err := e.m.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindTelnet, Target: "192.0.2.21"}); code(err) != contracts.ErrUnavailable {
		t.Fatalf("want unavailable, got %v", err)
	}
	if !ep.closed {
		t.Fatal("endpoint not closed")
	}
	if l, _ := e.m.ListSessions(ctxb); len(l) != 0 {
		t.Fatal("orphaned session")
	}
}
