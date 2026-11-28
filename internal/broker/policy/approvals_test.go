package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/broker/session"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

type recSink struct {
	mu  sync.Mutex
	evs []contracts.Event
}

func (r *recSink) Emit(e contracts.Event) { r.mu.Lock(); r.evs = append(r.evs, e); r.mu.Unlock() }
func (r *recSink) has(typ, id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.evs {
		if e.Type == typ && (id == "" || e.Data["approval_id"] == id) {
			return true
		}
	}
	return false
}

func newPolicy(t *testing.T, d *db.DB, sink risk.EventSink) *Policy {
	t.Helper()
	p := New(Config{DB: d, Logger: quiet(), Events: sink, ApprovalHoldKey: testHoldKey})
	t.Cleanup(p.Close)
	if _, err := p.Reload(ctxb); err != nil {
		t.Fatal(err)
	}
	return p
}

var testHoldKey = []byte("0123456789abcdef0123456789abcdef")

func serialInfo() session.SessionInfo {
	return session.SessionInfo{ID: "s1", Kind: contracts.KindSerial, Target: "a1", AdapterID: "a1", TXMode: contracts.TXShared}
}

func checkTX(t *testing.T, p *Policy, data string, pr contracts.Principal) session.Decision {
	t.Helper()
	d, err := p.Check(ctxb, serialInfo(), contracts.TXRequest{Data: []byte(data), Principal: pr})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Regression: approvals lived in broker memory only. After a restart the
// automation approval is still pending and waitable, the client stays held,
// and once approved its identical resend is sent (once); interactive holds
// are dropped with an event.
func TestApprovalsSurviveBrokerRestart(t *testing.T) {
	d := openDB(t)
	doc(t, d, db.TableRiskRules, "approve debug", contracts.RiskRule{Pattern: `^\s*debug all`, Scope: "global", Action: contracts.RiskApproval}, true)
	p1 := newPolicy(t, d, nil)
	auto := checkTX(t, p1, "debug all\r", mcp("m1"))
	if auto.Action != session.NeedsApproval || auto.ApprovalID == "" {
		t.Fatalf("%+v", auto)
	}
	web := contracts.Principal{Name: "op", Source: contracts.SourceWeb, ClientID: "w1"}
	inter := checkTX(t, p1, "debug all\r", web)
	if inter.Action != session.NeedsApproval || inter.ApprovalID == "" {
		t.Fatalf("%+v", inter)
	}
	p1.Close()

	// Broker restart.
	sink := &recSink{}
	p2 := newPolicy(t, d, sink)
	n, err := p2.LoadApprovals(ctxb)
	if err != nil || n != 1 {
		t.Fatalf("restored %d %v", n, err)
	}
	a, err := p2.Approvals().Get(ctxb, auto.ApprovalID)
	if err != nil || a.State != contracts.ApprovalPending || a.Command == "" {
		t.Fatalf("automation approval %+v %v", a, err)
	}
	w, err := p2.Approvals().Get(ctxb, inter.ApprovalID)
	if err != nil || w.State != contracts.ApprovalExpired || w.DecidedBy != DecidedByRestart {
		t.Fatalf("interactive approval %+v %v", w, err)
	}
	if !sink.has("approval.dropped", inter.ApprovalID) {
		t.Fatal("no approval.dropped event")
	}
	// Still held: the client's next request is refused with the pending id.
	if dd := checkTX(t, p2, "debug all\r", mcp("m1")); dd.Action != session.Block || dd.Err == nil || dd.Err.Details["pending_approval_id"] != auto.ApprovalID {
		t.Fatalf("not held after restart: %+v", dd)
	}
	// Other clients are not held.
	if dd := checkTX(t, p2, "show run\r", mcp("m2")); dd.Action != session.Allow {
		t.Fatalf("%+v", dd)
	}
	// Waitable.
	got := make(chan contracts.Approval, 1)
	go func() {
		a, _ := p2.Approvals().Wait(testutil.Context(t), auto.ApprovalID)
		got <- a
	}()
	if _, err := p2.Approvals().Approve(ctxb, auto.ApprovalID, "ops"); err != nil {
		t.Fatal(err)
	}
	if a := testutil.Recv(t, "wait", got); a.State != contracts.ApprovalApproved {
		t.Fatalf("%+v", a)
	}
	// The identical retry is sent, exactly once.
	if dd := checkTX(t, p2, "debug all\r", mcp("m1")); dd.Action != session.Allow || dd.ApprovalID != auto.ApprovalID {
		t.Fatalf("approved retry not allowed: %+v", dd)
	}
	if dd := checkTX(t, p2, "debug all\r", mcp("m1")); dd.Action != session.NeedsApproval || dd.ApprovalID == auto.ApprovalID {
		t.Fatalf("grant must be one-shot: %+v", dd)
	}
	// The decision itself was persisted.
	p3 := newPolicy(t, d, nil)
	if _, err := p3.LoadApprovals(ctxb); err != nil {
		t.Fatal(err)
	}
	if a, _ := p3.Approvals().Get(ctxb, auto.ApprovalID); a.State != contracts.ApprovalApproved || a.DecidedBy != "ops" {
		t.Fatalf("decision not persisted: %+v", a)
	}
}

type clk struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clk) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clk) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func TestApprovalStoreExpiryPruneAndBounds(t *testing.T) {
	d := openDB(t)
	c := &clk{t: time.Now()}
	sink := &recSink{}
	s := NewApprovalStore(ApprovalStoreConfig{DB: d, Clock: c.now, MaxPending: 2, MaxHistory: 1, Events: sink, Logger: quiet()})
	var notified []string
	var nmu sync.Mutex
	cancel := s.Subscribe(func(a contracts.Approval) { nmu.Lock(); notified = append(notified, a.ID); nmu.Unlock() })
	a1, err := s.Create(ctxb, contracts.Approval{Source: contracts.SourceMCP, Action: "send"})
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := s.Create(ctxb, contracts.Approval{Source: contracts.SourceREST, Action: "send", ExpiresAt: c.now().Add(time.Hour)})
	if _, err := s.Create(ctxb, contracts.Approval{Source: contracts.SourceMCP}); err == nil {
		t.Fatal("max pending")
	}
	if l, _ := s.List(ctxb, risk.ListFilter{Source: contracts.SourceREST}); len(l) != 1 || l[0].ID != a2.ID {
		t.Fatalf("%+v", l)
	}
	if l, _ := s.List(ctxb, risk.ListFilter{Limit: 1}); len(l) != 1 || l[0].ID != a1.ID {
		t.Fatalf("%+v", l)
	}
	if _, err := s.Deny(ctxb, a2.ID, "ops"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Deny(ctxb, a2.ID, "ops"); err == nil {
		t.Fatal("conflict")
	}
	if _, err := s.Approve(ctxb, "nope", "ops"); err == nil {
		t.Fatal("not found")
	}
	c.add(risk.DefaultApprovalTTL + time.Second)
	exp, _ := s.ExpireDue(ctxb)
	if len(exp) != 1 || exp[0].ID != a1.ID || exp[0].State != contracts.ApprovalExpired {
		t.Fatalf("%+v", exp)
	}
	// MaxHistory 1: a2 (decided first) was pruned from memory and the DB.
	if _, err := s.Get(ctxb, a2.ID); err == nil {
		t.Fatal("pruned")
	}
	page, _ := d.MustDocs(db.TableApprovals).List(ctxb, db.DocListOptions{})
	if len(page.Items) != 1 {
		t.Fatalf("rows %d", len(page.Items))
	}
	cancel()
	nmu.Lock()
	if len(notified) != 2 {
		t.Fatalf("notified %v", notified)
	}
	nmu.Unlock()
	if !sink.has("approval.created", a1.ID) || !sink.has("approval.expired", a1.ID) || !sink.has("approval.denied", a2.ID) {
		t.Fatal("events")
	}
	// Wait on a decided approval returns immediately; unknown is not found.
	if a, err := s.Wait(ctxb, a1.ID); err != nil || a.State != contracts.ApprovalExpired {
		t.Fatal(a, err)
	}
	if _, err := s.Wait(ctxb, "nope"); err == nil {
		t.Fatal("wait unknown")
	}
}

func TestApprovalStoreLoadEdgeCases(t *testing.T) {
	d := openDB(t)
	c := &clk{t: time.Now()}
	s := NewApprovalStore(ApprovalStoreConfig{DB: d, Clock: c.now, Logger: quiet()})
	pend, _ := s.Create(ctxb, contracts.Approval{Source: contracts.SourceWorkflow, Action: "send"})
	short, _ := s.Create(ctxb, contracts.Approval{Source: contracts.SourceMCP, Action: "send", ExpiresAt: c.now().Add(time.Minute)})
	inter, _ := s.Create(ctxb, contracts.Approval{Source: contracts.SourceTCP, Action: "send"}) // no context: by source
	// A corrupt row is dropped on load.
	_, _ = d.MustDocs(db.TableApprovals).Create(ctxb, "junk", "not-an-approval", true)
	c.add(2 * time.Minute)
	sink := &recSink{}
	s2 := NewApprovalStore(ApprovalStoreConfig{DB: d, Clock: c.now, Events: sink, Logger: quiet()})
	n, err := s2.Load(ctxb)
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if a, _ := s2.Get(ctxb, pend.ID); a.State != contracts.ApprovalPending {
		t.Fatalf("%+v", a)
	}
	if a, _ := s2.Get(ctxb, short.ID); a.State != contracts.ApprovalExpired || a.DecidedBy != decidedByTTL {
		t.Fatalf("%+v", a)
	}
	if a, _ := s2.Get(ctxb, inter.ID); a.State != contracts.ApprovalExpired || a.DecidedBy != DecidedByRestart {
		t.Fatalf("%+v", a)
	}
	if !sink.has("approval.expired", short.ID) || !sink.has("approval.dropped", inter.ID) {
		t.Fatal("events")
	}
	page, _ := d.MustDocs(db.TableApprovals).List(ctxb, db.DocListOptions{})
	if len(page.Items) != 3 {
		t.Fatalf("junk row not dropped: %d", len(page.Items))
	}
	// Loading twice does not duplicate.
	if n, _ := s2.Load(ctxb); n != 1 {
		t.Fatal("reload", n)
	}
	// A restored pending approval without hold never matches.
	if _, _, ok := s2.checkRestored("s1", contracts.TXRequest{Data: []byte("x"), Principal: mcp("m")}); ok {
		t.Fatal("no hold")
	}
	// Memory-only store.
	m := NewApprovalStore(ApprovalStoreConfig{})
	if n, err := m.Load(ctxb); n != 0 || err != nil {
		t.Fatal(n, err)
	}
	if _, err := m.Create(ctxb, contracts.Approval{Source: contracts.SourceMCP}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctxb)
	cancel()
	if _, err := m.Create(ctx, contracts.Approval{}); err == nil {
		t.Fatal("cancelled ctx")
	}
	ctx2, cancel2 := context.WithTimeout(ctxb, 10*time.Millisecond)
	defer cancel2()
	l, _ := m.List(ctxb, risk.ListFilter{})
	if _, err := m.Wait(ctx2, l[0].ID); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	// Run stops with its context.
	rctx, rcancel := context.WithCancel(ctxb)
	done := make(chan struct{})
	go func() { m.Run(rctx, 0); close(done) }()
	rcancel()
	testutil.Recv(t, "run stopped", done)
}

func TestApprovalStorePersistFailure(t *testing.T) {
	d := openDB(t)
	s := NewApprovalStore(ApprovalStoreConfig{DB: d, Logger: quiet()})
	a, err := s.Create(ctxb, contracts.Approval{Source: contracts.SourceMCP})
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	if _, err := s.Create(ctxb, contracts.Approval{Source: contracts.SourceMCP}); err == nil {
		t.Fatal("create must fail closed when the DB is gone")
	}
	if l, _ := s.List(ctxb, risk.ListFilter{}); len(l) != 1 {
		t.Fatal("failed create left an entry")
	}
	// A decision still takes effect in memory (only logged).
	if got, err := s.Approve(ctxb, a.ID, "ops"); err != nil || got.State != contracts.ApprovalApproved {
		t.Fatal(got, err)
	}
	if _, err := s.Load(ctxb); err == nil {
		t.Fatal("load on closed DB")
	}
}

func TestRestoredGrantExpires(t *testing.T) {
	d := openDB(t)
	c := &clk{t: time.Now()}
	s := NewApprovalStore(ApprovalStoreConfig{DB: d, Clock: c.now, Logger: quiet(), HoldKey: testHoldKey})
	a, _ := s.Create(ctxb, contracts.Approval{Source: contracts.SourceMCP})
	req := contracts.TXRequest{Data: []byte("debug all\r"), Principal: mcp("m")}
	s.recordHold(a.ID, "s1", req)
	s.recordHold("unknown", "s1", req)
	s2 := NewApprovalStore(ApprovalStoreConfig{DB: d, Clock: c.now, Logger: quiet(), HoldKey: testHoldKey})
	if _, err := s2.Load(ctxb); err != nil {
		t.Fatal(err)
	}
	if id, allow, ok := s2.checkRestored("s1", req); !ok || allow || id != a.ID {
		t.Fatal("pending hold", id, allow, ok)
	}
	_, _ = s2.Approve(ctxb, a.ID, "ops")
	c.add(risk.DefaultGrantTTL + time.Second)
	if _, _, ok := s2.checkRestored("s1", req); ok {
		t.Fatal("expired grant must not allow")
	}
}

// Regression: persisted holds must not let the DB reveal (or allow offline
// guessing of) secrets in the held line: no raw bytes and no unkeyed hash.
func TestPersistedHoldRevealsNoSecret(t *testing.T) {
	d := openDB(t)
	doc(t, d, db.TableRiskRules, "approve users", contracts.RiskRule{Pattern: `^\s*username`, Scope: "global", Action: contracts.RiskApproval}, true)
	p := newPolicy(t, d, nil)
	line := "username admin secret Hunter2-CANARY\r"
	if dd := checkTX(t, p, line, mcp("m1")); dd.Action != session.NeedsApproval {
		t.Fatalf("%+v", dd)
	}
	sum := sha256.Sum256([]byte(line))
	page, _ := d.MustDocs(db.TableApprovals).List(ctxb, db.DocListOptions{})
	if len(page.Items) != 1 {
		t.Fatal(len(page.Items))
	}
	body := string(page.Items[0].Body)
	if strings.Contains(body, "Hunter2-CANARY") || strings.Contains(body, hex.EncodeToString(sum[:])) || !strings.Contains(body, "data_hmac") {
		t.Fatalf("approval row leaks the held line: %s", body)
	}
	// Without the key (lost/new key after restart) the hold never matches:
	// the identical resend needs a new approval (fail safe).
	s2 := NewApprovalStore(ApprovalStoreConfig{DB: d, Logger: quiet()})
	if _, err := s2.Load(ctxb); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := s2.checkRestored("s1", contracts.TXRequest{Data: []byte(line), Principal: mcp("m1")}); !ok {
		t.Fatal("pending hold still applies by client")
	}
	id := page.Items[0].Name
	_, _ = s2.Approve(ctxb, id, "ops")
	if _, allow, _ := s2.checkRestored("s1", contracts.TXRequest{Data: []byte(line), Principal: mcp("m1")}); allow {
		t.Fatal("a different key must not match the grant")
	}
}

func TestLoadOrCreateKey(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "run", "broker", "k.key")
	k1, err := LoadOrCreateKey(p)
	if err != nil || len(k1) != 32 {
		t.Fatal(k1, err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatal(st.Mode())
	}
	k2, err := LoadOrCreateKey(p)
	if err != nil || string(k1) != string(k2) {
		t.Fatal("key not stable")
	}
	_ = os.WriteFile(p, []byte("short"), 0o600)
	if _, err := LoadOrCreateKey(p); err == nil {
		t.Fatal("malformed key accepted")
	}
	if _, err := LoadOrCreateKey(filepath.Join(p, "sub")); err == nil {
		t.Fatal("unreadable path")
	}
}
