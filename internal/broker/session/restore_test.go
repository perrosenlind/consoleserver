package session

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/backend"
	"github.com/perrosenlind/consoleserver/internal/broker/store"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestWebFirstAttachReplaysRing(t *testing.T) {
	e := newEnv(t, nil)
	s := e.open(t)
	if err := e.fb.InjectRX(adapter, []byte("before-attach")); err != nil {
		t.Fatal(err)
	}
	sess, _ := e.m.Session(s.ID)
	eventually(t, "rx in ring", func() bool { return sess.Ring().HeadSeq() >= 1 })
	snap, _ := e.m.GetSession(ctxb, s.ID)
	if snap.HeadSeq == 0 || snap.LogKey != adapter || snap.Target != adapter {
		t.Fatalf("%+v", snap)
	}
	// WEB interactive from 0: replay.
	sub, err := e.m.Attach(ctxb, s.ID, web("w1"), 0, true)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	collect(t, sub, func(fs []contracts.Frame) bool { return strings.Contains(rxText(fs), "before-attach") })
	// Explicit tail for a non-interactive reader.
	sub2, err := e.m.Attach(ctxb, s.ID, contracts.Principal{Name: "mcp", Source: contracts.SourceMCP}, contracts.SeqFromTail, false)
	if err != nil {
		t.Fatal(err)
	}
	defer sub2.Close()
	collect(t, sub2, func(fs []contracts.Frame) bool { return strings.Contains(rxText(fs), "before-attach") })
	// REST from 0 stays live-only.
	sub3, err := e.m.Attach(ctxb, s.ID, contracts.Principal{Name: "r", Source: contracts.SourceREST}, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer sub3.Close()
	_ = e.fb.InjectRX(adapter, []byte("live"))
	fs := collect(t, sub3, func(fs []contracts.Frame) bool { return strings.Contains(rxText(fs), "live") })
	if strings.Contains(rxText(fs), "before-attach") {
		t.Fatal("REST attach replayed history")
	}
}

func TestShutdownSuspendsAndRestoreResumes(t *testing.T) {
	e := newEnv(t, nil)
	s := e.open(t)
	_ = e.fb.InjectRX(adapter, []byte("one"))
	sess, _ := e.m.Session(s.ID)
	eventually(t, "rx", func() bool { return sess.Ring().HeadSeq() >= 1 })
	if err := e.m.SetTXMode(ctxb, s.ID, contracts.TXReadOnly, "", web("x")); err != nil {
		t.Fatal(err)
	}
	head := sess.Ring().HeadSeq()
	if err := e.m.Shutdown(ctxb); err != nil {
		t.Fatal(err)
	}
	rec, err := e.st.GetSession(ctxb, s.ID)
	if err != nil || rec.State != store.StateSuspended || rec.ClosedAt != nil || rec.HeadSeq < head {
		t.Fatalf("%+v %v", rec, err)
	}
	// Output while no broker runs stays in the agent ring.
	_ = e.fb.InjectRX(adapter, []byte("while-down"))

	m2 := New(Config{Backend: e.fb, Store: e.st, Logs: e.logs.factory, Now: e.clock.Now, SweepInterval: time.Hour})
	defer m2.Shutdown(ctxb)
	ids, err := m2.Restore(ctxb)
	if err != nil || len(ids) != 1 || ids[0] != s.ID {
		t.Fatal(ids, err)
	}
	got, _ := m2.GetSession(ctxb, s.ID)
	if got.TXMode != contracts.TXReadOnly {
		t.Fatal(got.TXMode)
	}
	sub, err := m2.Attach(ctxb, s.ID, contracts.Principal{Name: "r", Source: contracts.SourceREST}, contracts.SeqFromTail, false)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	fs := collect(t, sub, func(fs []contracts.Frame) bool { return strings.Contains(rxText(fs), "while-down") })
	for _, f := range fs {
		if f.Seq != 0 && f.Seq <= head {
			t.Fatalf("session seq not monotonic: %d <= %d", f.Seq, head)
		}
	}
	if id, ok := m2.SerialSessionFor(adapter); !ok || id != s.ID {
		t.Fatal(id, ok)
	}
}

func TestRestoreCrashAndOtherKinds(t *testing.T) {
	st := store.NewMemory()
	now := time.Now().UTC()
	_ = st.SaveSession(ctxb, store.SessionRecord{ID: "s_crash", Kind: contracts.KindSerial, Target: adapter, State: contracts.SessionActive, HeadSeq: 10, TXMode: contracts.TXExclusive, CreatedAt: now})
	_ = st.SaveSession(ctxb, store.SessionRecord{ID: "s_ssh", Kind: contracts.KindSSH, Target: "p", State: contracts.SessionActive, CreatedAt: now.Add(time.Second)})
	_ = st.SaveSession(ctxb, store.SessionRecord{ID: "s_gone", Kind: contracts.KindSerial, Target: "", State: contracts.SessionActive, CreatedAt: now.Add(2 * time.Second)})
	e := newEnv(t, func(c *Config) { c.Store = st })
	ids, err := e.m.Restore(ctxb)
	if err != nil || len(ids) != 1 || ids[0] != "s_crash" {
		t.Fatal(ids, err)
	}
	sess, _ := e.m.Session("s_crash")
	if sess.Ring().TailSeq() <= 10+1<<20-1 {
		t.Fatal("crash restore must leave seq headroom", sess.Ring().TailSeq())
	}
	if snap := sess.Snapshot(); snap.TXMode != contracts.TXShared {
		t.Fatal("exclusive not kept", snap.TXMode)
	}
	for _, id := range []string{"s_ssh", "s_gone"} {
		if r, _ := st.GetSession(ctxb, id); r.ClosedAt == nil {
			t.Fatalf("%s not closed", id)
		}
	}
	// A second open record for the same adapter is superseded.
	_ = st.SaveSession(ctxb, store.SessionRecord{ID: "s_dup", Kind: contracts.KindSerial, Target: adapter, CreatedAt: now})
	if ids, _ := e.m.Restore(ctxb); len(ids) != 0 {
		t.Fatal(ids)
	}
	if r, _ := st.GetSession(ctxb, "s_dup"); r.ClosedAt == nil {
		t.Fatal("dup not closed")
	}
}

type failList struct{ *store.Memory }

func (failList) ListOpenSessions(context.Context) ([]store.SessionRecord, error) {
	return nil, contracts.Errf(contracts.ErrInternal, "db down")
}

func TestRestoreStoreError(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.Store = failList{store.NewMemory()} })
	if _, err := e.m.Restore(ctxb); err == nil {
		t.Fatal("expected error")
	}
}

type bgResolver struct {
	mu sync.Mutex
	bg bool
}

func (r *bgResolver) ResolveAdapter(_ context.Context, id string) (AdapterInfo, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return AdapterInfo{ID: id, Key: id, Name: "CONSOLE-01", Settings: contracts.DefaultSerialSettings(), BackgroundLogging: r.bg}, nil
}

func TestEnsureSerialAndUpdateAdapter(t *testing.T) {
	res := &bgResolver{}
	e := newEnv(t, func(c *Config) { c.Adapters = res })
	s, err := e.m.EnsureSerial(ctxb, adapter)
	if err != nil {
		t.Fatal(err)
	}
	if s.Logging || s.Title != "CONSOLE-01" {
		t.Fatalf("%+v", s)
	}
	e.m.UpdateAdapter(AdapterInfo{ID: adapter, BackgroundLogging: true, Name: "CONSOLE-02"})
	if got, _ := e.m.GetSession(ctxb, s.ID); !got.Logging {
		t.Fatal("background logging not started")
	}
	e.m.UpdateAdapter(AdapterInfo{ID: adapter, BackgroundLogging: false})
	if got, _ := e.m.GetSession(ctxb, s.ID); got.Logging {
		t.Fatal("background logging not stopped")
	}
	e.m.UpdateAdapter(AdapterInfo{ID: "unknown"}) // no session: no-op
	if _, ok := e.m.SerialSessionFor("unknown"); ok {
		t.Fatal("unknown")
	}
}

func TestDecisionErrAndHooks(t *testing.T) {
	var mu sync.Mutex
	var rx, closed []string
	custom := contracts.Errf(contracts.ErrRiskBlocked, "held")
	custom.Details = map[string]any{"pending_approval_id": "ap1"}
	e := newEnv(t, func(c *Config) {
		c.OnRX = func(id string, d []byte) { mu.Lock(); rx = append(rx, string(d)); mu.Unlock() }
		c.OnClosed = func(id string) { mu.Lock(); closed = append(closed, id); mu.Unlock() }
		c.Filters = []TXFilter{TXFilterFunc(func(_ context.Context, _ SessionInfo, req contracts.TXRequest) (Decision, error) {
			switch string(req.Data) {
			case "block":
				return Decision{Action: Block, Err: custom}, nil
			case "approve":
				return Decision{Action: NeedsApproval, ApprovalID: "a2", Err: contracts.Errf(contracts.ErrApprovalRequired, "wait")}, nil
			}
			return Decision{Action: Allow}, nil
		})}
	})
	s := e.open(t)
	err := e.m.Send(ctxb, s.ID, contracts.TXRequest{Data: []byte("block"), Principal: web("w")})
	if err != custom {
		t.Fatal(err)
	}
	if err := e.m.Send(ctxb, s.ID, contracts.TXRequest{Data: []byte("approve"), Principal: web("w")}); code(err) != contracts.ErrApprovalRequired {
		t.Fatal(err)
	}
	_ = e.fb.InjectRX(adapter, []byte("hello"))
	eventually(t, "OnRX", func() bool { mu.Lock(); defer mu.Unlock(); return len(rx) > 0 && rx[0] == "hello" })
	_ = e.m.CloseSession(ctxb, s.ID, web("w"))
	mu.Lock()
	defer mu.Unlock()
	if len(closed) != 1 || closed[0] != s.ID {
		t.Fatal(closed)
	}
}

func TestNetLogKeyAndCredentialsZeroed(t *testing.T) {
	var ep backend.Endpoint
	e := newEnv(t, func(c *Config) {
		c.NetLogKey = func(req contracts.OpenSessionRequest) string { return "ssh-01PROFILE" }
		c.NetDial = func(ctx context.Context, req contracts.OpenSessionRequest) (backend.Endpoint, error) {
			ep = &idleEndpoint{done: make(chan struct{})}
			return ep, nil
		}
	})
	creds := &contracts.SessionCredentials{Password: []byte("pw")}
	s, err := e.m.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindSSH, Target: "01PROFILE", Credentials: creds, Principal: web("w")})
	if err != nil {
		t.Fatal(err)
	}
	if s.LogKey != "ssh-01PROFILE" {
		t.Fatal(s.LogKey)
	}
	_ = e.m.CloseSession(ctxb, s.ID, web("w"))
	if string(creds.Password) != "\x00\x00" {
		t.Fatal("credentials not zeroed")
	}
}

// idleEndpoint runs until closed.
type idleEndpoint struct {
	once sync.Once
	done chan struct{}
}

func (i *idleEndpoint) Run(ctx context.Context, _ backend.Sink) error {
	select {
	case <-ctx.Done():
	case <-i.done:
	}
	return nil
}
func (i *idleEndpoint) Write(context.Context, []byte) error    { return nil }
func (i *idleEndpoint) Resize(context.Context, int, int) error { return nil }
func (i *idleEndpoint) Close(context.Context) error {
	i.once.Do(func() { close(i.done) })
	return nil
}

func TestRestoreRetriesWhileAgentDown(t *testing.T) {
	st := store.NewMemory()
	_ = st.SaveSession(ctxb, store.SessionRecord{ID: "s_keep", Kind: contracts.KindSerial, Target: adapter, State: store.StateSuspended, HeadSeq: 3, CreatedAt: time.Now()})
	e := newEnv(t, func(c *Config) { c.Store = st })
	e.fb.SetDown(true)
	if ids, err := e.m.Restore(ctxb); err != nil || len(ids) != 0 {
		t.Fatal(ids, err)
	}
	if r, _ := st.GetSession(ctxb, "s_keep"); r.ClosedAt != nil {
		t.Fatal("record must be kept while the agent is down")
	}
	e.fb.SetDown(false)
	if ids, err := e.m.Restore(ctxb); err != nil || len(ids) != 1 {
		t.Fatal(ids, err)
	}
}
