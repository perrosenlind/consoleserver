package wiring

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// stateBroker is a BrokerApprovals that honours the state filter.
type stateBroker struct {
	mu    sync.Mutex
	as    []contracts.Approval
	err   error
	calls int
}

func (b *stateBroker) ListApprovals(_ context.Context, st contracts.ApprovalState) ([]contracts.Approval, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls++
	if b.err != nil {
		return nil, b.err
	}
	var out []contracts.Approval
	for _, a := range b.as {
		if st == "" || a.State == st {
			out = append(out, a)
		}
	}
	return out, nil
}

func (b *stateBroker) set(id string, st contracts.ApprovalState, by string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := range b.as {
		if b.as[i].ID == id {
			b.as[i].State, b.as[i].DecidedBy = st, by
		}
	}
}

func mirrorOf(t *testing.T, st risk.Store, bid string) contracts.Approval {
	t.Helper()
	l, _ := st.List(context.Background(), risk.ListFilter{})
	for _, a := range l {
		if a.Context[ctxBrokerApproval] == bid {
			return a
		}
	}
	return contracts.Approval{}
}

func waitMirror(t *testing.T, st risk.Store, bid string, want contracts.ApprovalState) contracts.Approval {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if m := mirrorOf(t, st, bid); m.ID != "" && m.State == want {
			return m
		}
		if time.Now().After(deadline) {
			t.Fatalf("mirror of %s not %s: %+v", bid, want, mirrorOf(t, st, bid))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A broker-held approval withdrawn by the typing user's Cancel leaves the
// app queue (the Approvals badge) with comment "cancelled by user".
func TestMirrorReconcilesWithdrawn(t *testing.T) {
	a, _, _ := build(t)
	st := a.Services.Risk.Approvals()
	exp := time.Now().Add(time.Minute)
	b := &stateBroker{as: []contracts.Approval{
		{ID: "b-1", SessionID: "s1", Source: contracts.SourceWeb, Action: "send", RuleID: "r", State: contracts.ApprovalPending, ExpiresAt: exp},
		{ID: "b-2", SessionID: "s1", Source: contracts.SourceWeb, Action: "send", RuleID: "r", State: contracts.ApprovalPending, ExpiresAt: exp},
		{ID: "b-3", SessionID: "s1", Source: contracts.SourceMCP, Action: "send", RuleID: "r", State: contracts.ApprovalPending, ExpiresAt: exp},
		{ID: "b-4", SessionID: "s1", Source: contracts.SourceMCP, Action: "send", RuleID: "r", State: contracts.ApprovalPending, ExpiresAt: exp},
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { mirrorBrokerApprovals(ctx, b, st, 5*time.Millisecond, quiet()); close(done) }()
	defer func() { cancel(); <-done }()
	for _, id := range []string{"b-1", "b-2", "b-3", "b-4"} {
		waitMirror(t, st, id, contracts.ApprovalPending)
	}
	b.set("b-1", contracts.ApprovalDenied, "withdrawn:c1")
	b.set("b-2", contracts.ApprovalExpired, "system:ttl")
	b.set("b-3", contracts.ApprovalApproved, "ops@WEB")
	b.mu.Lock()
	b.as = b.as[:3] // b-4 vanished (e.g. broker restart without it)
	b.mu.Unlock()

	m1 := waitMirror(t, st, "b-1", contracts.ApprovalDenied)
	if m1.DecidedBy != "withdrawn:c1" || m1.Context["comment"] != CommentCancelled {
		t.Fatalf("withdrawn mirror %+v", m1)
	}
	if m2 := waitMirror(t, st, "b-2", contracts.ApprovalDenied); m2.Context["comment"] != "expired at the broker" {
		t.Fatalf("expired mirror %+v", m2)
	}
	if m3 := waitMirror(t, st, "b-3", contracts.ApprovalApproved); m3.DecidedBy != "ops@WEB" {
		t.Fatalf("approved mirror %+v", m3)
	}
	if m4 := waitMirror(t, st, "b-4", contracts.ApprovalDenied); m4.DecidedBy != "system:broker" {
		t.Fatalf("vanished mirror %+v", m4)
	}
	if l, _ := st.List(context.Background(), risk.ListFilter{State: contracts.ApprovalPending}); len(l) != 0 {
		t.Fatalf("still pending %+v", l)
	}
}

func TestReconcileMirrorsEdges(t *testing.T) {
	ctx := context.Background()
	ms := risk.NewMemStore(risk.MemConfig{})
	m, _ := ms.Create(ctx, contracts.Approval{RuleID: "r", Context: map[string]any{ctxBrokerApproval: "b-1"}})
	plain, _ := ms.Create(ctx, contracts.Approval{RuleID: "r"}) // not a mirror: untouched
	mine, _ := ms.List(ctx, risk.ListFilter{State: contracts.ApprovalPending})

	// The broker still lists it as pending in the full list (race): kept.
	b := &stateBroker{as: []contracts.Approval{{ID: "b-1", State: contracts.ApprovalPending}}}
	reconcileMirrors(ctx, b, ms, nil, mine, quiet())
	if a, _ := ms.Get(ctx, m.ID); a.State != contracts.ApprovalPending {
		t.Fatal("pending at broker was decided")
	}
	// A truncated pending list: no reconcile at all.
	full := make([]contracts.Approval, brokerListLimit)
	for i := range full {
		full[i] = contracts.Approval{ID: fmt.Sprint("x", i), State: contracts.ApprovalPending}
	}
	b = &stateBroker{}
	reconcileMirrors(ctx, b, ms, full, mine, quiet())
	if b.calls != 0 {
		t.Fatal("listed despite truncation")
	}
	// The complete pending list is authoritative: absent from it = settled,
	// even when the full list is truncated (history >= 256) or fails.
	b = &stateBroker{as: full} // b-1 is not among the listed history
	reconcileMirrors(ctx, b, ms, nil, mine, quiet())
	if a, _ := ms.Get(ctx, m.ID); a.State != contracts.ApprovalDenied || a.DecidedBy != "system:broker" {
		t.Fatalf("truncated history: %+v", a)
	}
	mErr, _ := ms.Create(ctx, contracts.Approval{RuleID: "r", Context: map[string]any{ctxBrokerApproval: "b-9"}})
	b = &stateBroker{err: errors.New("down")}
	reconcileMirrors(ctx, b, ms, nil, []contracts.Approval{mErr}, quiet())
	if a, _ := ms.Get(ctx, mErr.ID); a.State != contracts.ApprovalDenied {
		t.Fatalf("full list error: %+v", a)
	}
	// A store without comments: plain Deny / Approve with the broker's decider.
	m1, _ := ms.Create(ctx, contracts.Approval{RuleID: "r", Context: map[string]any{ctxBrokerApproval: "b-1"}})
	b = &stateBroker{as: []contracts.Approval{{ID: "b-1", State: contracts.ApprovalDenied, DecidedBy: "withdrawn:c1"}}}
	reconcileMirrors(ctx, b, ms, nil, []contracts.Approval{m1}, quiet())
	if a, _ := ms.Get(ctx, m1.ID); a.State != contracts.ApprovalDenied || a.DecidedBy != "withdrawn:c1" {
		t.Fatalf("%+v", a)
	}
	m2, _ := ms.Create(ctx, contracts.Approval{RuleID: "r", Context: map[string]any{ctxBrokerApproval: "b-2"}})
	b = &stateBroker{as: []contracts.Approval{{ID: "b-2", State: contracts.ApprovalApproved, DecidedBy: "ops"}}}
	reconcileMirrors(ctx, b, ms, nil, []contracts.Approval{m2}, quiet())
	if a, _ := ms.Get(ctx, m2.ID); a.State != contracts.ApprovalApproved {
		t.Fatalf("%+v", a)
	}
	// Already decided locally: the store error is only logged.
	reconcileMirrors(ctx, b, ms, nil, []contracts.Approval{m2}, quiet())
	if a, _ := ms.Get(ctx, plain.ID); a.State != contracts.ApprovalPending {
		t.Fatal("non-mirror touched")
	}
}
