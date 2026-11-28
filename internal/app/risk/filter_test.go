package risk

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var (
	webC1 = contracts.Principal{Name: "anonymous", Source: contracts.SourceWeb, ClientID: "c1"}
	webC2 = contracts.Principal{Name: "anonymous", Source: contracts.SourceWeb, ClientID: "c2"}
	mcpA  = contracts.Principal{Name: "anonymous", Source: contracts.SourceMCP, ClientID: "mcp-a"}
	mcpB  = contracts.Principal{Name: "anonymous", Source: contracts.SourceMCP, ClientID: "mcp-b"}
	sess  = contracts.Session{ID: "s1", Title: "FGT-LAB-A"}
)

var pwRe = regexp.MustCompile(`(password\s+)\S+`)

func testRedact(cmd string, _ Target) string { return pwRe.ReplaceAllString(cmd, "${1}«redacted»") }

type resubmits struct {
	mu   sync.Mutex
	reqs []contracts.TXRequest
	sids []string
}

func (r *resubmits) fn(sid string, req contracts.TXRequest) {
	r.mu.Lock()
	r.reqs = append(r.reqs, req)
	r.sids = append(r.sids, sid)
	r.mu.Unlock()
}

func (r *resubmits) get() []contracts.TXRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]contracts.TXRequest(nil), r.reqs...)
}

type fixture struct {
	f     *TXFilter
	store *MemStore
	clk   *fakeClock
	sink  *ChanSink
	rs    *resubmits
}

func newFixture(t *testing.T, rules []Rule, mod func(*FilterConfig)) *fixture {
	t.Helper()
	clk := newFakeClock(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	e, err := NewEngine(Policy{Rules: rules}, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	st := NewMemStore(MemConfig{Clock: clk.Now})
	fx := &fixture{store: st, clk: clk, sink: NewChanSink(64), rs: &resubmits{}}
	cfg := FilterConfig{Engine: e, Store: st, RedactCommand: testRedact, Resubmit: fx.rs.fn, Events: fx.sink, ApprovalTTL: time.Minute}
	if mod != nil {
		mod(&cfg)
	}
	fx.f = NewTXFilter(cfg)
	t.Cleanup(fx.f.Close)
	return fx
}

func defaultRules() []Rule {
	return []Rule{
		rr("blk.erase", `erase`, "", contracts.RiskBlock),
		rr("apr.reboot", `reboot`, "", contracts.RiskApproval),
		rr("blk.factory", `factoryreset`, "", contracts.RiskBlock),
	}
}

func (fx *fixture) send(t *testing.T, p contracts.Principal, data string) (Decision, error) {
	t.Helper()
	return fx.f.Check(context.Background(), sess, contracts.TXRequest{Data: []byte(data), Principal: p})
}

// typeKeys sends each byte as its own request, requiring Allow for all but
// the last, and returns the decision for the last.
func (fx *fixture) typeKeys(t *testing.T, p contracts.Principal, s string) (Decision, error) {
	t.Helper()
	for i := 0; i < len(s)-1; i++ {
		if d, err := fx.send(t, p, s[i:i+1]); err != nil || d.Verdict != Allow {
			t.Fatalf("key %q: %v %v", s[i], d, err)
		}
	}
	return fx.send(t, p, s[len(s)-1:])
}

func approvalID(t *testing.T, err error) string {
	t.Helper()
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrApprovalRequired {
		t.Fatalf("want approval_required, got %v", err)
	}
	id, _ := ce.Details["approval_id"].(string)
	if id == "" {
		t.Fatal("no approval_id")
	}
	return id
}

func TestWebKeystrokeApprovalResubmit(t *testing.T) {
	fx := newFixture(t, defaultRules(), nil)
	d, err := fx.typeKeys(t, webC1, "execute reboot\r")
	if d.Verdict != NeedsApproval {
		t.Fatalf("%+v", d)
	}
	id := approvalID(t, err)
	if d.ApprovalID != id || fx.f.PendingHold("s1") != id {
		t.Fatal("hold id")
	}
	a, _ := fx.store.Get(context.Background(), id)
	if a.Command != "execute reboot" || a.Source != contracts.SourceWeb || a.SessionID != "s1" || a.RuleID != "apr.reboot" || a.Action != "send" {
		t.Fatalf("%+v", a)
	}
	// Session-wide hold: same client, other WEB client and automation all refused.
	for _, p := range []contracts.Principal{webC1, webC2, mcpA} {
		d, err := fx.send(t, p, "x")
		if d.Verdict != Block || errCode(err) != contracts.ErrRiskBlocked || d.ApprovalID != id {
			t.Fatalf("%s during hold: %+v %v", p.ClientID, d, err)
		}
	}
	if _, err := fx.store.Approve(context.Background(), id, "ops"); err != nil {
		t.Fatal(err)
	}
	rs := fx.rs.get()
	if len(rs) != 1 || string(rs[0].Data) != "\r" || rs[0].Principal != webC1 {
		t.Fatalf("resubmits %+v", rs)
	}
	// Before the resend arrives others are still held.
	if d, _ := fx.send(t, webC2, "y"); d.Verdict != Block {
		t.Fatal("hold should persist until resend")
	}
	// The resend is allowed exactly once.
	d, err = fx.f.Check(context.Background(), sess, rs[0])
	if err != nil || d.Verdict != Allow || d.ApprovalID != id {
		t.Fatalf("resend: %+v %v", d, err)
	}
	if fx.f.PendingHold("s1") != "" {
		t.Fatal("hold not cleared")
	}
	// Line consumed: the next line is independent.
	if d, err := fx.typeKeys(t, webC1, "show ver\r"); err != nil || d.Verdict != Allow {
		t.Fatalf("%+v %v", d, err)
	}
	// Typing the same dangerous line again needs a new approval (one-shot).
	if _, err := fx.typeKeys(t, webC1, "execute reboot\r"); errCode(err) != contracts.ErrApprovalRequired {
		t.Fatal(err)
	}
}

func TestWebApprovalWithoutResubmit(t *testing.T) {
	fx := newFixture(t, defaultRules(), func(c *FilterConfig) { c.Resubmit = nil })
	_, err := fx.typeKeys(t, webC1, "reboot\r")
	id := approvalID(t, err)
	fx.store.Approve(context.Background(), id, "ops")
	if d, _ := fx.send(t, webC2, "\r"); d.Verdict != Block {
		t.Fatal("other client must not use the approval")
	}
	if d, err := fx.send(t, webC1, "\r"); err != nil || d.Verdict != Allow {
		t.Fatalf("user Enter after approval: %+v %v", d, err)
	}
}

func TestWebBlockKeepsLine(t *testing.T) {
	fx := newFixture(t, defaultRules(), nil)
	d, err := fx.typeKeys(t, webC1, "write erase\r")
	if d.Verdict != Block || errCode(err) != contracts.ErrRiskBlocked || d.RuleID != "blk.erase" {
		t.Fatalf("%+v %v", d, err)
	}
	ev := <-fx.sink.C
	if ev.Type != "risk.blocked" || ev.SessionID != "s1" {
		t.Fatalf("%+v", ev)
	}
	// The device still has "write erase" on its line; the user edits it
	// away. Until the echo confirms the erase, the device may still hold
	// "write erase" + the new text: refused.
	if d, err := fx.typeKeys(t, webC1, "\b\b\b\b\b\b\b\b\b\b\bshow\r"); d.Verdict != Block || errCode(err) != contracts.ErrRiskBlocked || d.Command != "write eraseshow" {
		t.Fatalf("unconfirmed edit: %+v %v", d, err)
	}
	fx.f.ObserveRX("s1", []byte(strings.Repeat("\b \b", 11)+"show"))
	if d, err := fx.send(t, webC1, "\r"); err != nil || d.Verdict != Allow {
		t.Fatalf("after edit: %+v %v", d, err)
	}
	// No hold after a block.
	if fx.f.PendingHold("s1") != "" {
		t.Fatal("hold after block")
	}
}

func TestWebDenyAndExpireClearHold(t *testing.T) {
	fx := newFixture(t, defaultRules(), nil)
	_, err := fx.typeKeys(t, webC1, "reboot\r")
	id := approvalID(t, err)
	fx.store.Deny(context.Background(), id, "ops")
	if fx.f.PendingHold("s1") != "" || len(fx.rs.get()) != 0 {
		t.Fatal("deny must clear hold and not resend")
	}
	// Line still "reboot": Enter again asks again.
	_, err = fx.send(t, webC1, "\r")
	id2 := approvalID(t, err)
	if id2 == id {
		t.Fatal("same id")
	}
	fx.clk.Advance(2 * time.Minute)
	fx.store.ExpireDue(context.Background())
	if fx.f.PendingHold("s1") != "" {
		t.Fatal("expiry must clear hold")
	}
	// Lazy expiry (no janitor): hold past its deadline no longer blocks.
	_, err = fx.send(t, webC1, "\r")
	approvalID(t, err)
	fx.clk.Advance(2 * time.Minute)
	if _, err := fx.send(t, webC1, "\x15"); err != nil {
		t.Fatalf("lazy expiry: %v", err)
	}
}

func TestWebWithdraw(t *testing.T) {
	for _, cancel := range []string{"\x03", "\x15"} {
		fx := newFixture(t, defaultRules(), nil)
		_, err := fx.typeKeys(t, webC1, "reboot\r")
		id := approvalID(t, err)
		if d, _ := fx.send(t, webC2, cancel); d.Verdict != Block {
			t.Fatal("only the holding client may withdraw")
		}
		if d, err := fx.send(t, webC1, cancel); err != nil || d.Verdict != Allow {
			t.Fatalf("withdraw: %+v %v", d, err)
		}
		a, _ := fx.store.Get(context.Background(), id)
		if a.State != contracts.ApprovalDenied || a.DecidedBy != "withdrawn:c1" {
			t.Fatalf("%+v", a)
		}
		// No echo yet: the device may have ignored the erase, so Enter is
		// checked against the old line again (never sent unchecked).
		d, err := fx.send(t, webC1, "\r")
		if d.Verdict != NeedsApproval || d.Command != "reboot" || d.LineLength != 6 {
			t.Fatalf("unconfirmed cancel: %+v %v", d, err)
		}
		if _, err := fx.send(t, webC1, cancel); err != nil {
			t.Fatal(err)
		}
		// The device echoes the erase: the line is empty, Enter is harmless.
		fx.f.ObserveRX("s1", []byte("^C\r\nR1# "))
		if d, err := fx.send(t, webC1, "\r"); err != nil || d.Verdict != Allow {
			t.Fatalf("%+v %v", d, err)
		}
	}
}

func TestAutomationMultiLine(t *testing.T) {
	fx := newFixture(t, defaultRules(), nil)
	payload := "show ver\rexecute reboot\rshow clock\r"
	d, err := fx.send(t, mcpA, payload)
	id := approvalID(t, err)
	if d.Verdict != NeedsApproval {
		t.Fatal(d)
	}
	a, _ := fx.store.Get(context.Background(), id)
	if a.Command != "execute reboot" || a.Context["lines"] != 3 {
		t.Fatalf("%+v", a)
	}
	// Same client is held; another automation client and WEB are not.
	if d, _ := fx.send(t, mcpA, "show ver\r"); d.Verdict != Block {
		t.Fatal("same client must be held")
	}
	if d, err := fx.send(t, mcpB, "show ver\r"); err != nil || d.Verdict != Allow {
		t.Fatalf("other client: %+v %v", d, err)
	}
	if d, err := fx.send(t, webC1, "get system status\r"); err != nil || d.Verdict != Allow {
		t.Fatalf("web: %+v %v", d, err)
	}
	// Wait + approve + resubmit identical payload.
	done := make(chan contracts.Approval, 1)
	go func() { r, _ := fx.store.Wait(context.Background(), id); done <- r }()
	fx.store.Approve(context.Background(), id, "ops")
	if r := <-done; r.State != contracts.ApprovalApproved {
		t.Fatal(r.State)
	}
	if len(fx.rs.get()) != 0 {
		t.Fatal("automation must not be auto-resent")
	}
	if d, err := fx.send(t, mcpA, payload); err != nil || d.Verdict != Allow || d.ApprovalID != id {
		t.Fatalf("resubmit: %+v %v", d, err)
	}
	// Grant is one-shot.
	if _, err := fx.send(t, mcpA, payload); errCode(err) != contracts.ErrApprovalRequired {
		t.Fatal(err)
	}
}

func TestAutomationGrantBoundToPayload(t *testing.T) {
	fx := newFixture(t, defaultRules(), nil)
	_, err := fx.send(t, mcpA, "execute reboot\r")
	id := approvalID(t, err)
	fx.store.Approve(context.Background(), id, "ops")
	if _, err := fx.send(t, mcpA, "execute reboot now\r"); errCode(err) != contracts.ErrApprovalRequired {
		t.Fatal("grant reused for a different payload")
	}
	// Different client cannot use it either.
	fx2 := newFixture(t, defaultRules(), nil)
	_, err = fx2.send(t, mcpA, "execute reboot\r")
	id = approvalID(t, err)
	fx2.store.Approve(context.Background(), id, "ops")
	if _, err := fx2.send(t, mcpB, "execute reboot\r"); errCode(err) != contracts.ErrApprovalRequired {
		t.Fatal("grant used by another client")
	}
	// Expired grant.
	fx2.clk.Advance(time.Hour)
	if _, err := fx2.send(t, mcpA, "execute reboot\r"); errCode(err) != contracts.ErrApprovalRequired {
		t.Fatal("expired grant used")
	}
	// Denied: no grant, and the hold is released.
	_, err = fx2.send(t, mcpB, "reboot\r")
	id = approvalID(t, err)
	fx2.store.Deny(context.Background(), id, "ops")
	if _, err := fx2.send(t, mcpB, "reboot\r"); errCode(err) != contracts.ErrApprovalRequired {
		t.Fatal("denied must re-ask")
	}
}

func TestAutomationBlockSendsNothing(t *testing.T) {
	fx := newFixture(t, defaultRules(), nil)
	d, err := fx.send(t, mcpA, "show ver\rwrite erase\r")
	if d.Verdict != Block || errCode(err) != contracts.ErrRiskBlocked {
		t.Fatal(d, err)
	}
	// block wins over approval in the same payload
	d, _ = fx.send(t, mcpA, "reboot\rerase\r")
	if d.Verdict != Block || d.RuleID != "blk.erase" {
		t.Fatalf("%+v", d)
	}
	// a partial trailing line is carried, not evaluated, and committed
	if d, err := fx.send(t, mcpA, "show ver\rexecute rebo"); err != nil || d.Verdict != Allow {
		t.Fatal(d, err)
	}
	if _, err := fx.send(t, mcpA, "ot\r"); errCode(err) != contracts.ErrApprovalRequired {
		t.Fatal("carried partial line not evaluated on completion")
	}
}

func TestCrossSourceAssembly(t *testing.T) {
	rules := []Rule{rr("web-only", `reboot`, "", contracts.RiskBlock, contracts.SourceWeb)}
	fx := newFixture(t, rules, nil)
	if d, _ := fx.send(t, webC1, "rebo"); d.Verdict != Allow {
		t.Fatal(d)
	}
	// MCP completes the line WEB started; WEB contributed, so the WEB rule applies.
	d, err := fx.send(t, mcpA, "ot\r")
	if d.Verdict != Block || errCode(err) != contracts.ErrRiskBlocked {
		t.Fatalf("%+v %v", d, err)
	}
	// MCP alone is not covered by the WEB-only rule.
	fx.send(t, mcpA, "\x15")
	if d, err := fx.send(t, mcpA, "reboot\r"); err != nil || d.Verdict != Allow {
		t.Fatalf("%+v %v", d, err)
	}
}

func TestUncertainLineUsesDisplay(t *testing.T) {
	fx := newFixture(t, defaultRules(), nil)
	fx.f.ObserveRX("s1", nil)
	fx.f.ObserveRX("s1", []byte("FGT-LAB-A # "))
	if d, _ := fx.typeKeys(t, webC1, "execute fact\t"); d.Verdict != Allow {
		t.Fatal(d)
	}
	// Device echoes the typed text and the TAB completion.
	fx.f.ObserveRX("s1", []byte("execute factoryreset "))
	d, err := fx.send(t, webC1, "\r")
	if d.Verdict != Block || errCode(err) != contracts.ErrRiskBlocked || d.RuleID != "blk.factory" {
		t.Fatalf("tab completion: %+v %v", d, err)
	}
	// History recall: up-arrow, device redraws the recalled line.
	fx2 := newFixture(t, defaultRules(), nil)
	fx2.f.ObserveRX("s1", []byte("R1#"))
	fx2.send(t, webC1, "\x1b[A")
	fx2.f.ObserveRX("s1", []byte("\r\x1b[KR1#write erase"))
	if d, _ := fx2.send(t, webC1, "\r"); d.Verdict != Block {
		t.Fatalf("history recall: %+v", d)
	}
	// Anchored rule matches the text after the prompt.
	fx3 := newFixture(t, []Rule{rr("anch", `^reload\b`, "", contracts.RiskBlock)}, nil)
	fx3.f.ObserveRX("s1", []byte("R1# "))
	fx3.send(t, webC1, "rel\t")
	fx3.f.ObserveRX("s1", []byte("reload "))
	if d, _ := fx3.send(t, webC1, "\r"); d.Verdict != Block {
		t.Fatalf("anchored: %+v", d)
	}
}

func TestLineTerminators(t *testing.T) {
	fx := newFixture(t, defaultRules(), nil)
	// CRLF counts as one line.
	_, err := fx.send(t, mcpA, "reboot\r\n")
	id := approvalID(t, err)
	a, _ := fx.store.Get(context.Background(), id)
	if a.Context["lines"] != 1 {
		t.Fatalf("lines %v", a.Context["lines"])
	}
	// ^C abandons a typed line (nothing executes); ^Z executes.
	fx2 := newFixture(t, defaultRules(), nil)
	if d, err := fx2.send(t, webC1, "reboot\x03"); err != nil || d.Verdict != Allow {
		t.Fatal(d, err)
	}
	if d, _ := fx2.send(t, webC1, "reboot\x1a"); d.Verdict != NeedsApproval {
		t.Fatal(d)
	}
	// Blank lines are not evaluated.
	fx3 := newFixture(t, []Rule{rr("any", `.*`, "", contracts.RiskBlock)}, nil)
	if d, err := fx3.send(t, mcpA, "\r\r\n\n"); err != nil || d.Verdict != Allow {
		t.Fatal(d, err)
	}
}

func TestResolveAndScopes(t *testing.T) {
	rules := []Rule{rr("v", `reload`, "vendor:cisco", contracts.RiskBlock)}
	fx := newFixture(t, rules, func(c *FilterConfig) {
		c.Resolve = func(ctx context.Context, s contracts.Session) (Target, error) {
			switch s.ID {
			case "cisco":
				return Target{Vendor: "cisco", Device: "r1"}, nil
			case "broken":
				return Target{}, errors.New("db down")
			case "other":
				return Target{Vendor: "juniper"}, nil
			}
			return Target{}, nil
		}
	})
	ctx := context.Background()
	if d, _ := fx.f.Check(ctx, contracts.Session{ID: "cisco"}, contracts.TXRequest{Data: []byte("reload\r"), Principal: webC1}); d.Verdict != Block {
		t.Fatal("vendor rule")
	}
	if d, _ := fx.f.Check(ctx, contracts.Session{ID: "other"}, contracts.TXRequest{Data: []byte("reload\r"), Principal: webC1}); d.Verdict != Allow {
		t.Fatal("other vendor")
	}
	// Unknown vendor: vendor block rules of every vendor apply.
	if d, _ := fx.f.Check(ctx, contracts.Session{ID: "unknown"}, contracts.TXRequest{Data: []byte("reload\r"), Principal: webC1}); d.Verdict != Block || !d.VendorUnknown {
		t.Fatalf("unknown vendor: %+v", d)
	}
	d, err := fx.f.Check(ctx, contracts.Session{ID: "broken"}, contracts.TXRequest{Data: []byte("x"), Principal: webC1})
	if d.Verdict != Block || errCode(err) != contracts.ErrUnavailable {
		t.Fatalf("fail closed: %+v %v", d, err)
	}
}

func TestStoreFullFailsClosed(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	e, _ := NewEngine(Policy{Rules: defaultRules()}, clk.Now)
	st := NewMemStore(MemConfig{Clock: clk.Now, MaxPending: 1})
	f := NewTXFilter(FilterConfig{Engine: e, Store: st})
	defer f.Close()
	ctx := context.Background()
	f.Check(ctx, contracts.Session{ID: "a"}, contracts.TXRequest{Data: []byte("reboot\r"), Principal: mcpA})
	d, err := f.Check(ctx, contracts.Session{ID: "b"}, contracts.TXRequest{Data: []byte("reboot\r"), Principal: mcpA})
	if d.Verdict != Block || errCode(err) != contracts.ErrResourceLimit {
		t.Fatalf("%+v %v", d, err)
	}
	// Non-contract store errors map to internal.
	f2 := NewTXFilter(FilterConfig{Engine: e, Store: failStore{st}})
	defer f2.Close()
	if _, err := f2.Check(ctx, contracts.Session{ID: "c"}, contracts.TXRequest{Data: []byte("reboot\r"), Principal: mcpA}); errCode(err) != contracts.ErrInternal {
		t.Fatal(err)
	}
	// Without RedactCommand the command is omitted.
	a, _ := st.List(ctx, ListFilter{})
	if a[0].Command != "" || a[0].Context["bytes"] != 6 {
		t.Fatalf("%+v", a[0])
	}
}

// hookStore runs fn after the inner Create, before the filter registers
// the approval (simulates a very fast approver or a concurrent withdraw).
type hookStore struct {
	*MemStore
	fn func(a contracts.Approval)
}

func (h hookStore) Create(ctx context.Context, a contracts.Approval) (contracts.Approval, error) {
	c, err := h.MemStore.Create(ctx, a)
	if err == nil && h.fn != nil {
		h.fn(c)
	}
	return c, err
}

func TestApprovedBeforeRegistered(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	e, _ := NewEngine(Policy{Rules: defaultRules()}, clk.Now)
	inner := NewMemStore(MemConfig{Clock: clk.Now})
	rs := &resubmits{}
	st := hookStore{MemStore: inner, fn: func(a contracts.Approval) { inner.Approve(context.Background(), a.ID, "bot") }}
	f := NewTXFilter(FilterConfig{Engine: e, Store: st, Resubmit: rs.fn})
	defer f.Close()
	_, err := f.Check(context.Background(), sess, contracts.TXRequest{Data: []byte("reboot\r"), Principal: webC1})
	approvalID(t, err)
	got := rs.get()
	if len(got) != 1 || string(got[0].Data) != "reboot\r" {
		t.Fatalf("early approval lost: %+v", got)
	}
	if d, err := f.Check(context.Background(), sess, got[0]); err != nil || d.Verdict != Allow {
		t.Fatal(d, err)
	}
}

func TestWithdrawnWhileCreating(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	e, _ := NewEngine(Policy{Rules: defaultRules()}, clk.Now)
	inner := NewMemStore(MemConfig{Clock: clk.Now})
	var f *TXFilter
	var during Decision
	st := hookStore{MemStore: inner, fn: func(contracts.Approval) {
		// placeholder hold blocks others, the holder may withdraw
		if d, _ := f.Check(context.Background(), sess, contracts.TXRequest{Data: []byte("x"), Principal: webC2}); d.Verdict != Block {
			t.Error("placeholder hold must block")
		}
		during, _ = f.Check(context.Background(), sess, contracts.TXRequest{Data: []byte("\x03"), Principal: webC1})
	}}
	f = NewTXFilter(FilterConfig{Engine: e, Store: st})
	defer f.Close()
	_, err := f.Check(context.Background(), sess, contracts.TXRequest{Data: []byte("reboot\r"), Principal: webC1})
	id := approvalID(t, err)
	if during.Verdict != Allow {
		t.Fatalf("withdraw during create: %+v", during)
	}
	a, _ := inner.Get(context.Background(), id)
	if a.State != contracts.ApprovalDenied || a.DecidedBy != "withdrawn:c1" {
		t.Fatalf("%+v", a)
	}
	if f.PendingHold("s1") != "" {
		t.Fatal("hold remains")
	}
}

func TestActionApprovedBeforeRegistered(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	rules := []Rule{{RiskRule: contracts.RiskRule{ID: "a", Pattern: `.`, Action: contracts.RiskApproval, Enabled: true}, Kind: MatchAction}}
	e, _ := NewEngine(Policy{Rules: rules}, clk.Now)
	inner := NewMemStore(MemConfig{Clock: clk.Now})
	g := NewActionGuard(e, hookStore{MemStore: inner, fn: func(a contracts.Approval) { inner.Approve(context.Background(), a.ID, "bot") }}, 0, 0, nil)
	defer g.Close()
	req := ActionRequest{Action: "config.apply", Principal: mcpA}
	if _, err := g.Check(context.Background(), req); errCode(err) != contracts.ErrApprovalRequired {
		t.Fatal(err)
	}
	g.store = inner // retry without the auto-approver
	if d, err := g.Check(context.Background(), req); err != nil || d.Verdict != Allow {
		t.Fatalf("early approval lost: %+v %v", d, err)
	}
}

func TestOverlongLineFailsClosed(t *testing.T) {
	fx := newFixture(t, defaultRules(), func(c *FilterConfig) { c.MaxLine = 64 })
	pad := strings.Repeat(" ", 100)
	d, err := fx.send(t, mcpA, pad+"reboot\r")
	if d.Verdict != Block || errCode(err) != contracts.ErrRiskBlocked || d.RuleID != "builtin.line-too-long" {
		t.Fatalf("automation: %+v %v", d, err)
	}
	// WEB keystrokes: the overflowing keystrokes are forwarded, Enter is refused.
	if _, err := fx.typeKeys(t, webC1, pad+"x"); err != nil {
		t.Fatal(err)
	}
	if d, _ := fx.send(t, webC1, "\r"); d.Verdict != Block {
		t.Fatalf("web: %+v", d)
	}
	// ^U clears the line and the overflow state.
	if d, err := fx.send(t, webC1, "\x15show\r"); err != nil || d.Verdict != Allow {
		t.Fatalf("after ^U: %+v %v", d, err)
	}
}

func TestActionGrantBoundToParameters(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	rules := []Rule{{RiskRule: contracts.RiskRule{ID: "a", Pattern: `^config\.apply$`, Action: contracts.RiskApproval, Enabled: true}, Kind: MatchAction}}
	e, _ := NewEngine(Policy{Rules: rules}, clk.Now)
	st := NewMemStore(MemConfig{Clock: clk.Now})
	g := NewActionGuard(e, st, 0, 0, nil)
	defer g.Close()
	reqA := ActionRequest{Action: "config.apply", Principal: mcpA, Summary: "apply A", Context: map[string]any{"b": 2, "a": 1}}
	_, err := g.Check(ctx, reqA)
	st.Approve(ctx, approvalID(t, err), "ops")
	reqB := reqA
	reqB.Summary = "apply B"
	if _, err := g.Check(ctx, reqB); errCode(err) != contracts.ErrApprovalRequired {
		t.Fatal("grant spent on different summary")
	}
	reqC := reqA
	reqC.Context = map[string]any{"a": 1, "b": 3}
	if _, err := g.Check(ctx, reqC); errCode(err) != contracts.ErrApprovalRequired {
		t.Fatal("grant spent on different parameters")
	}
	same := reqA
	same.Context = map[string]any{"a": 1, "b": 2} // same content, different map
	if d, err := g.Check(ctx, same); err != nil || d.Verdict != Allow {
		t.Fatalf("%+v %v", d, err)
	}
	// Unencodable context: approvals work but never produce a grant.
	bad := ActionRequest{Action: "config.apply", Principal: mcpB, Context: map[string]any{"ch": make(chan int)}}
	_, err = g.Check(ctx, bad)
	st.Approve(ctx, approvalID(t, err), "ops")
	if _, err := g.Check(ctx, bad); errCode(err) != contracts.ErrApprovalRequired {
		t.Fatal("grant issued for unencodable context")
	}
}

func TestEmitWithoutSink(t *testing.T) {
	fx := newFixture(t, defaultRules(), func(c *FilterConfig) { c.Events = nil })
	if d, _ := fx.send(t, webC1, "erase\r"); d.Verdict != Block {
		t.Fatal(d)
	}
}

type failStore struct{ *MemStore }

func (failStore) Create(context.Context, contracts.Approval) (contracts.Approval, error) {
	return contracts.Approval{}, errors.New("disk on fire")
}

func TestPreAuthorizedEvent(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	e, _ := NewEngine(Policy{Rules: defaultRules(), PreAuth: []PreAuthorization{
		{ID: "nightly", Enabled: true, RuleIDs: []string{"apr.reboot"}, Principals: []string{"workflow:*"}},
	}}, clk.Now)
	sink := NewChanSink(4)
	f := NewTXFilter(FilterConfig{Engine: e, Store: NewMemStore(MemConfig{Clock: clk.Now}), Events: sink, RedactCommand: testRedact})
	defer f.Close()
	wf := contracts.Principal{Source: contracts.SourceWorkflow, ClientID: "workflow:upgrade"}
	d, err := f.Check(context.Background(), sess, contracts.TXRequest{Data: []byte("execute reboot\r"), Principal: wf})
	if err != nil || d.Verdict != Allow || d.PreAuthID != "nightly" {
		t.Fatalf("%+v %v", d, err)
	}
	ev := <-sink.C
	if ev.Type != "risk.preauthorized" || ev.Data["command"] != "execute reboot" {
		t.Fatalf("%+v", ev)
	}
}

func TestApprovalCommandRedacted(t *testing.T) {
	fx := newFixture(t, []Rule{rr("pw", `password`, "", contracts.RiskApproval)}, nil)
	_, err := fx.send(t, mcpA, "set password Hunter2\r")
	id := approvalID(t, err)
	a, _ := fx.store.Get(context.Background(), id)
	if a.Command != "set password «redacted»" {
		t.Fatalf("%q", a.Command)
	}
}

func TestFilterSessionsBounded(t *testing.T) {
	fx := newFixture(t, defaultRules(), func(c *FilterConfig) { c.MaxSessions = 2 })
	ctx := context.Background()
	for _, id := range []string{"a", "b", "a", "c"} {
		fx.f.Check(ctx, contracts.Session{ID: id}, contracts.TXRequest{Data: []byte("rebo"), Principal: webC1})
	}
	fx.f.mu.Lock()
	n := len(fx.f.sessions)
	_, hasB := fx.f.sessions["b"]
	fx.f.mu.Unlock()
	if n != 2 || hasB {
		t.Fatalf("sessions %d hasB %v", n, hasB)
	}
	fx.f.Forget("a")
	if fx.f.PendingHold("a") != "" {
		t.Fatal("forgotten")
	}
	// decision for a forgotten session is ignored
	_, err := fx.f.Check(ctx, contracts.Session{ID: "z"}, contracts.TXRequest{Data: []byte("reboot\r"), Principal: webC1})
	id := approvalID(t, err)
	fx.f.Forget("z")
	fx.store.Approve(ctx, id, "ops")
	if len(fx.rs.get()) != 0 {
		t.Fatal("resend for forgotten session")
	}
	// decisions not made by this filter are ignored
	other, _ := fx.store.Create(ctx, contracts.Approval{})
	fx.store.Approve(ctx, other.ID, "x")
}

func TestGrantsBounded(t *testing.T) {
	fx := newFixture(t, defaultRules(), nil)
	ctx := context.Background()
	for i := 0; i < maxGrantsPerSession+5; i++ {
		p := contracts.Principal{Source: contracts.SourceMCP, ClientID: string(rune('A' + i))}
		_, err := fx.f.Check(ctx, sess, contracts.TXRequest{Data: []byte("reboot\r"), Principal: p})
		fx.store.Approve(ctx, approvalID(t, err), "ops")
		fx.clk.Advance(time.Millisecond)
	}
	s := fx.f.session("s1", false)
	s.mu.Lock()
	n := len(s.grants)
	s.mu.Unlock()
	if n != maxGrantsPerSession {
		t.Fatalf("grants %d", n)
	}
}

func TestNewTXFilterPanicsWithoutDeps(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("no panic")
		}
	}()
	NewTXFilter(FilterConfig{})
}

func TestDefaultInteractive(t *testing.T) {
	for s, want := range map[contracts.Source]bool{
		contracts.SourceWeb: true, contracts.SourceRFC2217: true, contracts.SourceTCP: true,
		contracts.SourceMCP: false, contracts.SourceREST: false, contracts.SourceMacro: false,
		contracts.SourceWorkflow: false, contracts.SourceTrigger: false, contracts.SourceSystem: false,
	} {
		if DefaultInteractive(s) != want {
			t.Errorf("%s", s)
		}
	}
}

func TestFilterConcurrent(t *testing.T) {
	fx := newFixture(t, defaultRules(), nil)
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sid := contracts.Session{ID: []string{"x", "y"}[i%2]}
			p := contracts.Principal{Source: []contracts.Source{contracts.SourceWeb, contracts.SourceMCP}[i%2], ClientID: string(rune('a' + i))}
			for j := 0; j < 100; j++ {
				d, err := fx.f.Check(ctx, sid, contracts.TXRequest{Data: []byte("reboot\r"), Principal: p})
				if d.Verdict == NeedsApproval {
					var ce *contracts.Error
					errors.As(err, &ce)
					id := ce.Details["approval_id"].(string)
					if j%2 == 0 {
						fx.store.Approve(ctx, id, "ops")
					} else {
						fx.store.Deny(ctx, id, "ops")
					}
				}
				fx.f.ObserveRX(sid.ID, []byte("R1# "))
				fx.f.Check(ctx, sid, contracts.TXRequest{Data: []byte("\x15show\r"), Principal: p})
			}
		}(i)
	}
	wg.Wait()
}

func TestActionGuard(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	rules := RulesFromContract([]contracts.RiskRule{
		{ID: "nat", Pattern: `action:^network\.nat\.`, Action: contracts.RiskApproval, Enabled: true},
		{ID: "wipe", Pattern: `action:^system\.wipe$`, Action: contracts.RiskBlock, Enabled: true},
	})
	e, _ := NewEngine(Policy{Rules: rules}, clk.Now)
	st := NewMemStore(MemConfig{Clock: clk.Now})
	sink := NewChanSink(8)
	g := NewActionGuard(e, st, 0, 0, sink)
	defer g.Close()
	req := ActionRequest{Action: "network.nat.enable", Principal: mcpA, Target: Target{Device: "d1"}, Summary: "enable NAT on eth1", Context: map[string]any{"iface": "eth1"}}

	if d, err := g.Check(ctx, ActionRequest{Action: "config.read", Principal: mcpA}); err != nil || d.Verdict != Allow {
		t.Fatal(d, err)
	}
	d, err := g.Check(ctx, ActionRequest{Action: "system.wipe", Principal: mcpA})
	if d.Verdict != Block || errCode(err) != contracts.ErrRiskBlocked {
		t.Fatal(d, err)
	}
	if ev := <-sink.C; ev.Type != "risk.blocked" {
		t.Fatal(ev)
	}
	_, err = g.Check(ctx, req)
	id := approvalID(t, err)
	a, _ := st.Get(ctx, id)
	if a.Action != "network.nat.enable" || a.Command != "enable NAT on eth1" || a.DeviceID != "d1" || a.Context["iface"] != "eth1" {
		t.Fatalf("%+v", a)
	}
	st.Approve(ctx, id, "ops")
	if d, err := g.Check(ctx, req); err != nil || d.Verdict != Allow || d.ApprovalID != id {
		t.Fatalf("grant: %+v %v", d, err)
	}
	if _, err := g.Check(ctx, req); errCode(err) != contracts.ErrApprovalRequired {
		t.Fatal("one-shot")
	}
	// denied: no grant
	_, err = g.Check(ctx, ActionRequest{Action: "network.nat.disable", Principal: mcpA})
	id = approvalID(t, err)
	st.Deny(ctx, id, "ops")
	if _, err := g.Check(ctx, ActionRequest{Action: "network.nat.disable", Principal: mcpA}); errCode(err) != contracts.ErrApprovalRequired {
		t.Fatal(err)
	}
	// expired grant
	_, err = g.Check(ctx, ActionRequest{Action: "network.nat.x", Principal: mcpB})
	st.Approve(ctx, approvalID(t, err), "ops")
	clk.Advance(time.Hour)
	if _, err := g.Check(ctx, ActionRequest{Action: "network.nat.x", Principal: mcpB}); errCode(err) != contracts.ErrApprovalRequired {
		t.Fatal("expired grant used")
	}
	// unrelated approvals ignored
	other, _ := st.Create(ctx, contracts.Approval{})
	st.Approve(ctx, other.ID, "x")
}

func TestActionGuardErrorsAndBounds(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	rules := []Rule{{RiskRule: contracts.RiskRule{ID: "a", Pattern: `.`, Action: contracts.RiskApproval, Enabled: true}, Kind: MatchAction}}
	e, _ := NewEngine(Policy{Rules: rules}, clk.Now)
	st := NewMemStore(MemConfig{Clock: clk.Now, MaxPending: 1})
	g := NewActionGuard(e, st, time.Minute, time.Minute, nil)
	defer g.Close()
	g.Check(ctx, ActionRequest{Action: "x1", Principal: mcpA})
	if d, err := g.Check(ctx, ActionRequest{Action: "x2", Principal: mcpA}); d.Verdict != Block || errCode(err) != contracts.ErrResourceLimit {
		t.Fatal(d, err)
	}
	g2 := NewActionGuard(e, failStore{st}, 0, 0, nil)
	defer g2.Close()
	if _, err := g2.Check(ctx, ActionRequest{Action: "x3", Principal: mcpA}); errCode(err) != contracts.ErrInternal {
		t.Fatal(err)
	}
	// blocked without sink does not panic
	e2, _ := NewEngine(Policy{Rules: []Rule{{RiskRule: contracts.RiskRule{ID: "b", Pattern: `.`, Action: contracts.RiskBlock, Enabled: true}, Kind: MatchAction}}}, clk.Now)
	g3 := NewActionGuard(e2, st, 0, 0, nil)
	defer g3.Close()
	if d, _ := g3.Check(ctx, ActionRequest{Action: "y"}); d.Verdict != Block {
		t.Fatal(d)
	}
	// grant map bounded
	st2 := NewMemStore(MemConfig{Clock: clk.Now, MaxPending: MaxActionGrants + 10})
	g4 := NewActionGuard(e, st2, 0, 0, nil)
	defer g4.Close()
	for i := 0; i < MaxActionGrants+3; i++ {
		_, err := g4.Check(ctx, ActionRequest{Action: "z", Principal: contracts.Principal{ClientID: string(rune(0x100 + i))}})
		st2.Approve(ctx, approvalID(t, err), "ops")
		clk.Advance(time.Millisecond)
	}
	g4.mu.Lock()
	n := len(g4.grants)
	g4.mu.Unlock()
	if n != MaxActionGrants {
		t.Fatalf("grants %d", n)
	}
}
