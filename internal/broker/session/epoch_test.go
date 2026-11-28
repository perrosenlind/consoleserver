package session

import (
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/backend"
	"github.com/perrosenlind/consoleserver/internal/broker/backend/fake"
	"github.com/perrosenlind/consoleserver/internal/broker/store"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Broker and agent restart together: the persisted cursor {E0, 1} is from
// the old agent ring; by the time the broker comes back the new agent ring
// has more frames than the old cursor. All of them must be delivered, with
// one explicit agent_restarted gap, and the persisted cursor must move to
// the new epoch.
func TestBrokerAndAgentRestartEpochResume(t *testing.T) {
	fb := fake.New()
	fb.AddPort(adapter)
	st := store.NewMemory()
	m1 := New(Config{Backend: fb, Store: st, SweepInterval: time.Hour})
	s1, _ := m1.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter})
	eventually(t, "connected", func() bool { return fb.StreamCount(adapter) == 1 })
	fb.InjectRX(adapter, []byte("old"))
	sess, _ := m1.Session(s1.ID)
	eventually(t, "consumed", func() bool { return sess.portEP.LastSeq() == 1 })
	m1.Shutdown(ctxb)
	oldEpoch := fb.Epoch()
	if c, _, _ := st.GetAgentCursor(ctxb, adapter); c.Epoch != oldEpoch || c.Seq != 1 {
		t.Fatalf("cursor %+v", c)
	}

	fb.Restart() // agent restarts while the broker is down
	if _, err := fb.OpenPort(ctxb, adapter, contracts.PortOpenRequest{}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"n1", "n2", "n3"} {
		fb.InjectRX(adapter, []byte(c))
	}

	m2 := New(Config{Backend: fb, Store: st, SweepInterval: time.Hour})
	defer m2.Shutdown(ctxb)
	s2, err := m2.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter})
	if err != nil {
		t.Fatal(err)
	}
	sess2, _ := m2.Session(s2.ID)
	eventually(t, "new ring delivered from its tail", func() bool {
		fs, _, _ := sess2.Ring().Read(0, 0)
		return rxText(fs) == "n1n2n3"
	})
	gaps := 0
	for _, ev := range ringEvents(sess2, contracts.EvGap) {
		if ev.Data["reason"] == backend.ReasonAgentRestarted {
			gaps++
		}
	}
	if gaps != 1 {
		t.Fatalf("want one agent_restarted gap, got %d", gaps)
	}
	m2.Sweep()
	sess2.persistCursor()
	if c, _, _ := st.GetAgentCursor(ctxb, adapter); c.Epoch != fb.Epoch() || c.Seq != 3 || c.Epoch == oldEpoch {
		t.Fatalf("cursor after resume %+v", c)
	}
}

// A legacy cursor (no epoch) above the agent head is ignored.
func TestLegacyCursorAboveHead(t *testing.T) {
	fb := fake.New()
	fb.AddPort(adapter)
	st := store.NewMemory()
	_ = st.SetAgentCursor(ctxb, adapter, store.AgentCursor{Seq: 999})
	m := New(Config{Backend: fb, Store: st, SweepInterval: time.Hour})
	defer m.Shutdown(ctxb)
	s, _ := m.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter})
	eventually(t, "connected", func() bool { return fb.StreamCount(adapter) == 1 })
	fb.InjectRX(adapter, []byte("live"))
	sess, _ := m.Session(s.ID)
	eventually(t, "live", func() bool {
		fs, _, _ := sess.Ring().Read(0, 0)
		return strings.Contains(rxText(fs), "live")
	})
}
