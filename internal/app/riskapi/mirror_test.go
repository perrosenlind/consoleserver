package riskapi

import (
	"context"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func shortMirrorWait(t *testing.T, d time.Duration) {
	t.Helper()
	old, oldPoll := mirrorWait, mirrorPoll
	mirrorWait, mirrorPoll = d, 10*time.Millisecond
	t.Cleanup(func() { mirrorWait, mirrorPoll = old, oldPoll })
}

// The terminal pane gets the broker's approval id in the WS refusal; the
// app decides it through the app-side mirror (context.broker_approval_id),
// including the typed phrase of a critical rule, and the notifier forwards
// the decision to the broker.
func TestDecideByBrokerApprovalID(t *testing.T) {
	shortMirrorWait(t, 2*time.Second)
	e := newEnv(t)
	ctx := context.Background()
	st := e.s.Approvals()
	if err := e.s.d.DB.Settings().Set(ctx, "app.general", map[string]any{"critical_confirmation": risk.ConfirmPhraseDevice}); err != nil {
		t.Fatal(err)
	}
	brokerCtx := map[string]any{CtxBrokerApproval: "apr-broker-1", "critical": true, "confirm_phrase": "CONSOLE-02", "mode": risk.ModeConfirm}
	m, err := st.Create(ctx, contracts.Approval{Source: contracts.SourceWeb, SessionID: "s1", Action: "send", RuleID: "vendor.fortinet.factory-reset", Context: brokerCtx})
	if err != nil {
		t.Fatal(err)
	}
	var eb errBody
	if c := e.do("POST", "/api/v1/approvals/apr-broker-1/approve", map[string]any{"confirm": "RUN"}, &eb); c != 400 || eb.Error.Details["confirm_phrase"] != "CONSOLE-02" {
		t.Fatalf("wrong phrase via broker id %d %+v", c, eb)
	}
	var ar approvalView
	if c := e.do("POST", "/api/v1/approvals/apr-broker-1/approve", map[string]any{"confirm": "console-02"}, &ar); c != 200 || ar.ID != m.ID || ar.State != contracts.ApprovalApproved {
		t.Fatalf("approve via broker id %d %+v", c, ar)
	}
	e.nt.mu.Lock()
	n := len(e.nt.got)
	e.nt.mu.Unlock()
	if n != 1 {
		t.Fatalf("decision not forwarded to the broker: %d", n)
	}

	// The mirror may appear a moment after the refusal: the decision waits for it.
	go func() {
		time.Sleep(100 * time.Millisecond)
		_, _ = st.Create(ctx, contracts.Approval{Source: contracts.SourceWeb, SessionID: "s1", Action: "send", RuleID: "r",
			Context: map[string]any{CtxBrokerApproval: "apr-broker-2"}})
	}()
	if c := e.do("POST", "/api/v1/approvals/apr-broker-2/deny", nil, &ar); c != 200 || ar.State != contracts.ApprovalDenied {
		t.Fatalf("deny via late mirror %d %+v", c, ar)
	}
}

func TestDecideUnknownIDTimesOut(t *testing.T) {
	shortMirrorWait(t, 50*time.Millisecond)
	e := newEnv(t)
	if c := e.do("POST", "/api/v1/approvals/apr-missing/approve", nil, nil); c != 404 {
		t.Fatalf("missing: %d", c)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	mirrorWait = time.Hour
	if _, err := e.s.resolveApproval(ctx, "apr-missing"); err == nil {
		t.Fatalf("cancelled lookup: %v", err)
	}
}
