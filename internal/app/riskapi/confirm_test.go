package riskapi

import (
	"context"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Built-in (vendor) rules: action is patchable and persisted as an override
// of the vendor default; DELETE reverts both enabled and action.
func TestVendorRuleActionOverride(t *testing.T) {
	e := newEnv(t)
	var got ruleView
	if c := e.do("PATCH", "/api/v1/risk-rules/vendor.cisco.reload", map[string]any{"action": "bogus"}, nil); c != 400 {
		t.Fatal("bad action accepted")
	}
	if c := e.do("PATCH", "/api/v1/risk-rules/vendor.cisco.reload", map[string]any{"action": "confirm"}, &got); c != 200 ||
		got.Action != contracts.RiskConfirm || got.ActionOverride != contracts.RiskConfirm || !got.Overridden || !got.Enabled {
		t.Fatalf("patch action %d %+v", c, got)
	}
	if vr := vendorRow(t, e); vr.Action != contracts.RiskConfirm || vr.ID != "vendor.cisco.reload" {
		t.Fatalf("row %+v", vr)
	}
	// The engine uses the override (confirm) for the cisco target.
	var res EvalResult
	if c := e.do("POST", "/api/v1/risk-rules/evaluate", map[string]any{"text": "reload", "session_id": "s-cisco", "source": "WEB"}, &res); c != 200 || res.Action != contracts.RiskConfirm {
		t.Fatalf("evaluate %d %+v", c, res)
	}
	// A rebuild keeps the override.
	if err := e.s.Rebuild(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.s.Rule("vendor.cisco.reload"); r.Action != contracts.RiskConfirm {
		t.Fatalf("after rebuild %+v", r)
	}
	// Enabled and action together; setting the default action clears the
	// action override but keeps the (enabled) override.
	got = ruleView{}
	if c := e.do("PATCH", "/api/v1/risk-rules/vendor.cisco.reload", map[string]any{"action": "approval", "enabled": false}, &got); c != 200 ||
		got.Action != contracts.RiskApproval || got.ActionOverride != "" || got.Enabled || !got.Overridden {
		t.Fatalf("back to default action %d %+v", c, got)
	}
	if c := e.do("PATCH", "/api/v1/risk-rules/vendor.cisco.reload", map[string]any{"action": "block"}, &got); c != 200 || got.Action != contracts.RiskBlock {
		t.Fatalf("block %d %+v", c, got)
	}
	if c := e.do("DELETE", "/api/v1/risk-rules/vendor.cisco.reload", nil, nil); c != 204 {
		t.Fatal("revert")
	}
	if r, _ := e.s.Rule("vendor.cisco.reload"); r.Action != contracts.RiskApproval || !r.Enabled || r.Overridden || r.ActionOverride != "" {
		t.Fatalf("reverted %+v", r)
	}
	// Other fields stay read-only.
	if c := e.do("PATCH", "/api/v1/risk-rules/vendor.cisco.reload", map[string]any{"action": "block", "scope": "global"}, nil); c != 400 {
		t.Fatal("scope patch allowed")
	}
	// User rules accept confirm, consequence and critical.
	var ur ruleView
	if c := e.do("POST", "/api/v1/risk-rules", map[string]any{"name": "Nuke", "pattern": `^nuke\b`, "scope": "global", "action": "confirm",
		"consequence": "destroys everything", "critical": true, "enabled": true}, &ur); c != 201 && c != 200 {
		t.Fatalf("create confirm %d", c)
	}
	if ur.Action != contracts.RiskConfirm || ur.Consequence != "destroys everything" || !ur.Critical {
		t.Fatalf("%+v", ur)
	}
	// UpdateRule directly: empty action means unchanged.
	cur, _ := e.s.Rule("vendor.cisco.reload")
	in := cur
	in.Action = ""
	in.Enabled = false
	if out, _, err := e.s.UpdateRule(context.Background(), cur.ID, in); err != nil || out.Action != contracts.RiskApproval || out.Enabled {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestCheckConfirmPhrase(t *testing.T) {
	crit := contracts.Approval{Context: map[string]any{"critical": true, "confirm_phrase": "CONSOLE-02"}}
	for _, tc := range []struct {
		a     contracts.Approval
		typed string
		ok    bool
	}{
		{crit, "console-02", true},
		{crit, " CONSOLE-02 ", true},
		{crit, "", false},
		{crit, "RUN", false},
		{contracts.Approval{Context: map[string]any{"critical": true}}, "", true},
		{contracts.Approval{Context: map[string]any{"confirm_phrase": "X"}}, "", true},
		{contracts.Approval{}, "", true},
	} {
		err := CheckConfirmPhrase(tc.a, tc.typed)
		if (err == nil) != tc.ok {
			t.Fatalf("%+v %q: %v", tc.a.Context, tc.typed, err)
		}
		if err != nil {
			ce := err.(*contracts.Error)
			if ce.Code != contracts.ErrInvalid || ce.Details["confirm_phrase"] != "CONSOLE-02" || ce.Details["field"] != "confirm" {
				t.Fatalf("%+v", ce)
			}
		}
	}
}

// Critical approvals (e.g. an in-pane confirm of a factory reset) require
// the typed phrase on approve; deny never does.
func TestApproveCriticalNeedsPhrase(t *testing.T) {
	shortMirrorWait(t, 50*time.Millisecond)
	e := newEnv(t)
	ctx := context.Background()
	st := e.s.Approvals()
	a, _ := st.Create(ctx, contracts.Approval{Source: contracts.SourceWeb, SessionID: "s1", Action: "send", RuleID: "vendor.fortinet.factory-reset",
		Context: map[string]any{"critical": true, "confirm_phrase": "RUN", "mode": risk.ModeConfirm}})
	var eb errBody
	if c := e.do("POST", "/api/v1/approvals/"+a.ID+"/approve", nil, &eb); c != 400 || eb.Error.Code != contracts.ErrInvalid {
		t.Fatalf("approve without phrase %d %+v", c, eb)
	}
	if c := e.do("POST", "/api/v1/approvals/"+a.ID+"/approve", map[string]any{"confirm": "nope"}, nil); c != 400 {
		t.Fatal("wrong phrase")
	}
	var ar approvalView
	if c := e.do("POST", "/api/v1/approvals/"+a.ID+"/approve", map[string]any{"confirm": "run"}, &ar); c != 200 || ar.State != contracts.ApprovalApproved {
		t.Fatalf("approve %d %+v", c, ar)
	}
	b, _ := st.Create(ctx, contracts.Approval{Source: contracts.SourceWeb, Action: "send", RuleID: "r", Context: map[string]any{"critical": true, "confirm_phrase": "RUN"}})
	if c := e.do("POST", "/api/v1/approvals/"+b.ID+"/deny", nil, nil); c != 200 {
		t.Fatal("deny needs no phrase")
	}
	if c := e.do("POST", "/api/v1/approvals/nope/approve", map[string]any{"confirm": "RUN"}, nil); c != 404 {
		t.Fatal("missing approval")
	}
}
