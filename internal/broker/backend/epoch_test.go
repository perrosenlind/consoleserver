package backend_test

import (
	"context"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/broker/backend"
	"github.com/perrosenlind/consoleserver/internal/broker/backend/fake"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func (s *sink) count(t contracts.SessionEventType, reason string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, e := range s.events {
		if e.Type == t && (reason == "" || e.Data["reason"] == reason) {
			n++
		}
	}
	return n
}

// Broker and agent both restarted: the persisted cursor {E0, 2} belongs to
// the old agent ring, and the new ring already holds more than 2 frames.
// Without the epoch the stream would resume after seq 2 and silently skip
// the new ring's frames 1 and 2.
func TestPortEndpointEpochChangeResumesFromTail(t *testing.T) {
	fb := fake.New()
	fb.AddPort("k")
	old := fb.Epoch()
	fb.Restart()
	fb.OpenPort(context.Background(), "k", contracts.PortOpenRequest{})
	for _, c := range "12345" {
		fb.InjectRX("k", []byte(string(c)))
	}
	ep, s, _, _ := start(t, fb, "k", backend.PortEndpointOptions{StartSeq: 2, StartEpoch: old})
	eventually(t, "all frames of the new ring", func() bool { return s.RXString() == "12345" })
	if n := s.count(contracts.EvGap, backend.ReasonAgentRestarted); n != 1 {
		t.Fatalf("want exactly one agent_restarted gap, got %d", n)
	}
	if e, seq := ep.Cursor(); e != fb.Epoch() || seq != 5 {
		t.Fatalf("cursor %q %d", e, seq)
	}
	// Same epoch on reconnect: plain resume, no further gap.
	fb.DropStreams()
	fb.InjectRX("k", []byte("6"))
	eventually(t, "resume", func() bool { return s.RXString() == "123456" })
	if n := s.count(contracts.EvGap, backend.ReasonAgentRestarted); n != 1 {
		t.Fatalf("gap count %d", n)
	}
}

// Same cursor epoch as the agent: a normal resume without any gap.
func TestPortEndpointSameEpochResume(t *testing.T) {
	fb := fake.New()
	fb.AddPort("k")
	fb.OpenPort(context.Background(), "k", contracts.PortOpenRequest{})
	for _, c := range "abc" {
		fb.InjectRX("k", []byte(string(c)))
	}
	_, s, _, _ := start(t, fb, "k", backend.PortEndpointOptions{StartSeq: 2, StartEpoch: fb.Epoch()})
	eventually(t, "resume after 2", func() bool { return s.RXString() == "c" })
	if s.count(contracts.EvGap, "") != 0 {
		t.Fatal("unexpected gap")
	}
}

// An agent restart while the broker runs: the reopen heuristic and the
// epoch check both see the reset; exactly one gap is recorded, with and
// without an epoch-reporting agent, and output the new agent read before
// the broker reconnected is delivered from the ring tail.
func TestPortEndpointLiveAgentRestartSingleGap(t *testing.T) {
	for _, noEpoch := range []bool{false, true} {
		fb := fake.New()
		fb.SetNoEpoch(noEpoch)
		fb.AddPort("k")
		fb.OpenPort(context.Background(), "k", contracts.PortOpenRequest{})
		for i := 0; i < 5; i++ {
			fb.InjectRX("k", []byte("x"))
		}
		reopen := func(ctx context.Context) (contracts.PortInfo, error) {
			info, err := fb.OpenPort(ctx, "k", contracts.PortOpenRequest{})
			if err == nil {
				_ = fb.InjectRX("k", []byte("A"))
				info, _ = fb.Info("k")
			}
			return info, err
		}
		_, s, cancel, done := start(t, fb, "k", backend.PortEndpointOptions{Reopen: reopen})
		eventually(t, "old", func() bool { return s.RXString() == "xxxxx" })
		fb.Restart()
		eventually(t, "post-restart output from the tail", func() bool { return s.RXString() == "xxxxxA" })
		fb.InjectRX("k", []byte("B"))
		eventually(t, "live", func() bool { return s.RXString() == "xxxxxAB" })
		if n := s.count(contracts.EvGap, backend.ReasonAgentRestarted); n != 1 {
			t.Fatalf("noEpoch=%v: want one gap, got %d", noEpoch, n)
		}
		cancel()
		done <- <-done // leave a value for the cleanup receive
	}
}

type noEpochStream struct{ backend.PortStream }

func TestStreamEpochHelper(t *testing.T) {
	fb := fake.New()
	fb.AddPort("k")
	fb.OpenPort(context.Background(), "k", contracts.PortOpenRequest{})
	st, err := fb.Stream(context.Background(), "k", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if backend.StreamEpoch(st) == "" || backend.StreamEpoch(noEpochStream{}) != "" {
		t.Fatal("StreamEpoch")
	}
}
