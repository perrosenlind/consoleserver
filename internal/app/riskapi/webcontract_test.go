package riskapi

// Tests for the shapes used by web/src/features/policy/api.ts.

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestRiskRuleViewShape(t *testing.T) {
	e := newEnv(t)
	var line, act ruleView
	e.do("POST", "/api/v1/risk-rules", map[string]any{"name": "reboot", "pattern": "^reboot", "action": "approval"}, &line)
	e.do("POST", "/api/v1/risk-rules", map[string]any{"name": "apply", "pattern": `action:config\.apply`, "action": "approval", "sources": []string{}}, &act)
	if line.Builtin || line.Pattern != "^reboot" || act.Pattern != `action:config\.apply` || act.Kind != risk.MatchAction {
		t.Fatalf("%+v %+v", line, act)
	}
	var page struct {
		Items []map[string]any `json:"items"`
	}
	if c := e.do("GET", "/api/v1/risk-rules", nil, &page); c != 200 {
		t.Fatal(c)
	}
	byID := map[string]map[string]any{}
	for _, it := range page.Items {
		byID[it["id"].(string)] = it
	}
	v := byID["vendor.cisco.reload"]
	if v == nil || v["builtin"] != true || v["vendor"] != "cisco" {
		t.Fatalf("vendor rule %v", v)
	}
	if byID[act.ID]["pattern"] != `action:config\.apply` || byID[line.ID]["builtin"] != false {
		t.Fatalf("list %v", page.Items)
	}
	var got ruleView
	if e.do("GET", "/api/v1/risk-rules/"+act.ID, nil, &got); got.Pattern != `action:config\.apply` {
		t.Fatalf("get %+v", got)
	}
	// the stored row decodes as an action rule the way the broker reads
	// it (contracts.RiskRule + risk.RuleFromContract, no kind field)
	d, _ := e.s.rules.Get(context.Background(), act.ID)
	var cr contracts.RiskRule
	if err := json.Unmarshal(d.Body, &cr); err != nil {
		t.Fatal(err)
	}
	if rr := risk.RuleFromContract(cr); rr.Pattern != `config\.apply` || rr.Kind != risk.MatchAction {
		t.Fatalf("row %s", d.Body)
	}
	// PATCH name only keeps the action kind
	if c := e.do("PATCH", "/api/v1/risk-rules/"+act.ID, map[string]any{"name": "apply2"}, &got); c != 200 || got.Kind != risk.MatchAction || got.Pattern != `action:config\.apply` {
		t.Fatalf("patch name %d %+v", c, got)
	}
	// PATCH a pattern without prefix turns it into a line rule (UI kind switch)
	if c := e.do("PATCH", "/api/v1/risk-rules/"+act.ID, map[string]any{"pattern": "^apply"}, &got); c != 200 || got.Kind != risk.MatchLine || got.Pattern != "^apply" {
		t.Fatalf("patch to line %d %+v", c, got)
	}
	// ... and back
	if c := e.do("PATCH", "/api/v1/risk-rules/"+act.ID, map[string]any{"pattern": "action:x"}, &got); c != 200 || got.Kind != risk.MatchAction || got.Pattern != "action:x" {
		t.Fatalf("patch to action %d %+v", c, got)
	}
	// explicit kind wins over the prefix rule
	if c := e.do("PATCH", "/api/v1/risk-rules/"+act.ID, map[string]any{"pattern": "y", "kind": 1}, &got); c != 200 || got.Kind != risk.MatchAction || got.Pattern != "action:y" {
		t.Fatalf("patch explicit kind %d %+v", c, got)
	}
	// vendor rule: {enabled} patch works and is reported builtin
	if c := e.do("PATCH", "/api/v1/risk-rules/vendor.cisco.reload", map[string]any{"enabled": false}, &got); c != 200 || !got.Builtin || got.Enabled || got.Vendor != "cisco" {
		t.Fatalf("vendor patch %d %+v", c, got)
	}
	// UI-style edit body (name, pattern, scope, action, sources, enabled, description, priority)
	edit := map[string]any{"name": "r", "pattern": "^reload", "scope": "global", "action": "block", "sources": []string{"WEB"}, "enabled": true, "description": "d", "priority": 5}
	if c := e.do("PATCH", "/api/v1/risk-rules/"+line.ID, edit, &got); c != 200 || got.Priority != 5 || got.Action != contracts.RiskBlock {
		t.Fatalf("edit %d %+v", c, got)
	}
}

func TestViewRulePluginAndScope(t *testing.T) {
	v := viewRule(RiskRule{RiskRule: contracts.RiskRule{Scope: "global"}, Origin: OriginPlugin}, "w")
	if !v.Builtin || v.Vendor != "" || v.Warning != "w" {
		t.Fatalf("%+v", v)
	}
	v = viewRule(RiskRule{RiskRule: contracts.RiskRule{Scope: "device:d1"}, Origin: OriginVendor}, "")
	if !v.Builtin || v.Vendor != "" {
		t.Fatalf("%+v", v)
	}
}

func TestWindowPreAuthorization(t *testing.T) {
	e := newEnv(t)
	// Clock: Monday 2026-01-05 12:00 UTC.
	var rule, act ruleView
	e.do("POST", "/api/v1/risk-rules", map[string]any{"name": "reboot", "pattern": "^reboot", "action": "approval"}, &rule)
	e.do("POST", "/api/v1/risk-rules", map[string]any{"name": "apply", "pattern": `action:config\.apply`, "action": "approval"}, &act)
	weekly := []map[string]any{{"days": []int{1}, "start": "10:00", "end": "14:00"}}
	var w windowResp
	body := map[string]any{"name": "mon", "tz": "UTC", "weekly": weekly, "one_off": []any{}, "enabled": true,
		"pre_authorized_rule_ids": []string{rule.ID, " "}, "pre_authorized_actions": []string{}, "pre_authorized_sources": []string{"MCP"}}
	if c := e.do("POST", "/api/v1/maintenance-windows", body, &w); c != 201 || !w.Active || len(w.PreAuthorizedRuleIDs) != 1 || w.PreAuthorizedRuleIDs[0] != rule.ID {
		t.Fatalf("create %d %+v", c, w)
	}
	var res EvalResult
	e.do("POST", "/api/v1/risk-rules/evaluate", map[string]any{"text": "reboot", "source": "MCP"}, &res)
	if res.Action != contracts.RiskAllow || res.PreAuthID != PreAuthIDPrefix+w.ID {
		t.Fatalf("pre-authorized %+v", res)
	}
	e.do("POST", "/api/v1/risk-rules/evaluate", map[string]any{"text": "reboot", "source": "WEB"}, &res)
	if res.Action != contracts.RiskApproval {
		t.Fatalf("other source %+v", res)
	}
	// actions glob, all sources
	var w2 Window
	if c := e.do("PATCH", "/api/v1/maintenance-windows/"+w.ID, map[string]any{"pre_authorized_actions": []string{"config.*"}, "pre_authorized_rule_ids": nil, "pre_authorized_sources": nil}, &w2); c != 200 {
		t.Fatalf("patch %d", c)
	}
	e.do("POST", "/api/v1/risk-rules/evaluate", map[string]any{"text": "config.apply", "kind": "action", "source": "WEB"}, &res)
	if res.Action != contracts.RiskAllow || res.PreAuthID == "" {
		t.Fatalf("action pre-auth %+v", res)
	}
	// UI toInput round-trip: full window body (timestamps, description) via PATCH
	var cur map[string]any
	e.do("GET", "/api/v1/maintenance-windows/"+w.ID, nil, &cur)
	delete(cur, "id")
	delete(cur, "active")
	cur["enabled"] = false
	if c := e.do("PATCH", "/api/v1/maintenance-windows/"+w.ID, cur, &w2); c != 200 || w2.Enabled {
		t.Fatalf("round trip %d %+v", c, w2)
	}
	// disabled window: no pre-authorization
	e.do("POST", "/api/v1/risk-rules/evaluate", map[string]any{"text": "config.apply", "kind": "action", "source": "WEB"}, &res)
	if res.Action != contracts.RiskApproval {
		t.Fatalf("disabled window still pre-authorizes %+v", res)
	}
	// sources only = pre-authorizes nothing, but is accepted
	if c := e.do("POST", "/api/v1/maintenance-windows", map[string]any{"name": "s", "weekly": weekly, "pre_authorized_sources": []string{"WEB"}}, nil); c != 201 {
		t.Fatalf("sources only %d", c)
	}
	long := strings.Repeat("a", maxPreAuthEntryLen+1)
	many := make([]string, maxPreAuthEntries+1)
	for i := range many {
		many[i] = "r"
	}
	manySrc := make([]string, maxPreAuthEntries+1)
	for i := range manySrc {
		manySrc[i] = "WEB"
	}
	for _, bad := range []map[string]any{
		{"pre_authorized_actions": []string{"["}},
		{"pre_authorized_sources": []string{"ALIEN"}},
		{"pre_authorized_rule_ids": []string{long}},
		{"pre_authorized_rule_ids": many},
		{"pre_authorized_sources": manySrc},
		{"pre_authorized_principals": []string{"x"}},
	} {
		bad["name"], bad["weekly"] = "bad", weekly
		if c := e.do("POST", "/api/v1/maintenance-windows", bad, nil); c != 400 {
			t.Errorf("%v → %d", bad, c)
		}
	}
}

func TestRebuildSkipsInvalidPreAuth(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	_, _ = e.s.wins.Create(ctx, "w", map[string]any{"name": "w", "pre_authorized_actions": []string{"["}}, true)
	if err := e.s.Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	if len(e.s.Windows()) != 1 {
		t.Fatal("window with bad pre-auth dropped")
	}
	if d := e.s.Engine().Evaluate(risk.Input{Text: "x"}); d.Verdict != risk.Allow {
		t.Fatalf("%+v", d)
	}
}

func TestWindowPreAuthorizationMethod(t *testing.T) {
	if _, ok := (Window{PreAuthorizedSources: []contracts.Source{contracts.SourceWeb}}).PreAuthorization(); ok {
		t.Fatal("sources only must not pre-authorize")
	}
	w := Window{Window: risk.Window{ID: "w1"}, PreAuthorizedRuleIDs: []string{"r"}}
	pa, ok := w.PreAuthorization()
	if !ok || pa.ID != "window:w1" || pa.Window != "w1" || !pa.Enabled || len(pa.RuleIDs) != 1 {
		t.Fatalf("%+v", pa)
	}
}

func TestRedactionWebFields(t *testing.T) {
	e := newEnv(t)
	var r redactionResp
	body := map[string]any{"name": "tok", "pattern": `tok=(\S+)`, "scope": "global", "enabled": true, "replacement": "", "kind": "token"}
	if c := e.do("POST", "/api/v1/redaction-rules", body, &r); c != 201 || r.Kind != "token" {
		t.Fatalf("create %d %+v", c, r)
	}
	if c := e.do("PATCH", "/api/v1/redaction-rules/"+r.ID, map[string]any{"replacement": "***"}, &r); c != 200 || r.Replacement != "***" {
		t.Fatalf("patch %d %+v", c, r)
	}
	for _, bad := range []map[string]any{
		{"name": "x", "pattern": "x", "replacement": strings.Repeat("r", maxReplacement+1)},
		{"name": "x", "pattern": "x", "kind": "a\nb"},
	} {
		if c := e.do("POST", "/api/v1/redaction-rules", bad, nil); c != 400 {
			t.Errorf("%v → %d", bad, c)
		}
	}
	type testResp struct {
		Text     string `json:"text"`
		Redacted string `json:"redacted"`
		Changed  bool   `json:"changed"`
		Count    int    `json:"count"`
	}
	var tr testResp
	if c := e.do("POST", "/api/v1/redaction-rules/test", map[string]any{"text": "tok=abc tok=def"}, &tr); c != 200 || tr.Count != 2 || tr.Text != tr.Redacted || !tr.Changed || strings.Contains(tr.Text, "abc") {
		t.Fatalf("saved %d %+v", c, tr)
	}
	// inline (unsaved, even disabled) rule is tested alongside the saved set
	inline := []map[string]any{{"name": "", "pattern": `pin (\d+)`, "scope": "", "enabled": false, "replacement": ""}}
	if c := e.do("POST", "/api/v1/redaction-rules/test", map[string]any{"text": "pin 1234 tok=a", "rules": inline}, &tr); c != 200 || tr.Count != 2 || strings.Contains(tr.Text, "1234") {
		t.Fatalf("inline %d %+v", c, tr)
	}
	// nothing to mask
	if c := e.do("POST", "/api/v1/redaction-rules/test", map[string]any{"text": "hello", "rules": []any{}}, &tr); c != 200 || tr.Count != 0 || tr.Changed {
		t.Fatalf("plain %d %+v", c, tr)
	}
	tooMany := make([]map[string]any, maxInlineRules+1)
	for i := range tooMany {
		tooMany[i] = map[string]any{"pattern": "x"}
	}
	for _, bad := range []any{
		map[string]any{"text": "x", "rules": tooMany},
		map[string]any{"text": "x", "rules": []map[string]any{{"pattern": "("}}},
		map[string]any{"text": "x", "rules": []map[string]any{{"pattern": ""}}},
		map[string]any{"text": "x", "rules": []map[string]any{{"pattern": strings.Repeat("a", maxInlinePattern+1)}}},
		map[string]any{"text": "x", "rules": []map[string]any{{"pattern": "x", "scope": "planet:mars"}}},
		map[string]any{"text": "x", "rules": []map[string]any{{"pattern": "x", "bogus": 1}}},
	} {
		if c := e.do("POST", "/api/v1/redaction-rules/test", bad, nil); c != 400 {
			t.Errorf("%v → %d", bad, c)
		}
	}
}

func TestApprovalViewShape(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	var rule ruleView
	e.do("POST", "/api/v1/risk-rules", map[string]any{"name": "Reboot guard", "pattern": "^reboot", "action": "approval"}, &rule)
	a, _ := e.s.Approvals().Create(ctx, contracts.Approval{Source: contracts.SourceREST, Action: "send", RuleID: rule.ID, Context: map[string]any{"line": "reboot"}})
	var page struct {
		Items []approvalView `json:"items"`
	}
	if c := e.do("GET", "/api/v1/approvals?state=pending&limit=200", nil, &page); c != 200 || len(page.Items) != 1 || page.Items[0].RuleName != "Reboot guard" || page.Items[0].DecidedAt != nil {
		t.Fatalf("list %d %+v", c, page.Items)
	}
	var v approvalView
	if c := e.do("POST", "/api/v1/approvals/"+a.ID+"/deny", map[string]any{"comment": "not now"}, &v); c != 200 || v.Comment != "not now" ||
		v.DecidedAt == nil || v.DecidedAt.Before(v.CreatedAt) || v.Context["line"] != "reboot" || v.Context["comment"] != nil || v.RuleName != "Reboot guard" {
		t.Fatalf("deny %d %+v", c, v)
	}
	var raw map[string]any
	e.do("GET", "/api/v1/approvals/"+a.ID, nil, &raw)
	if raw["comment"] != "not now" || raw["decided_at"] == nil || raw["rule_name"] != "Reboot guard" {
		t.Fatalf("get %v", raw)
	}
}

func TestViewApprovalDoesNotMutate(t *testing.T) {
	src := map[string]any{ctxComment: "c", ctxDecidedAt: "2026-01-05T12:00:00Z", "k": "v"}
	v := viewApproval(contracts.Approval{RuleID: "r", Context: src}, "R", "")
	if v.Comment != "c" || v.DecidedAt == nil || v.RuleName != "R" || len(v.Context) != 1 || len(src) != 3 {
		t.Fatalf("%+v %v", v, src)
	}
	// a malformed decided_at stays in context; comment-only context → nil
	v = viewApproval(contracts.Approval{Context: map[string]any{ctxDecidedAt: "yesterday"}}, "", "")
	if v.DecidedAt != nil || v.Context[ctxDecidedAt] != "yesterday" {
		t.Fatalf("%+v", v)
	}
	v = viewApproval(contracts.Approval{Context: map[string]any{ctxComment: "x"}}, "", "")
	if v.Context != nil || v.Comment != "x" {
		t.Fatalf("%+v", v)
	}
	if v = viewApproval(contracts.Approval{}, "", "w"); v.Warning != "w" || v.Context != nil {
		t.Fatalf("%+v", v)
	}
}

func TestApprovalStreamFramesUseView(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var rule ruleView
	e.do("POST", "/api/v1/risk-rules", map[string]any{"name": "Guard", "pattern": "^x", "action": "approval"}, &rule)
	req, _ := http.NewRequestWithContext(ctx, "GET", e.srv.URL+"/api/v1/approvals/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rd := bufio.NewReader(resp.Body)
	for e.s.hub.count() == 0 {
		time.Sleep(time.Millisecond)
	}
	a, _ := e.s.Approvals().Create(context.Background(), contracts.Approval{RuleID: rule.ID, Action: "send"})
	if _, _, err := e.s.Decide(context.Background(), a.ID, true, contracts.Principal{Name: "op", Source: contracts.SourceWeb}, "ok"); err != nil {
		t.Fatal(err)
	}
	var got []approvalView
	deadline := time.After(5 * time.Second)
	for len(got) < 2 {
		select {
		case <-deadline:
			t.Fatalf("events %+v", got)
		default:
		}
		line, err := rd.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if d, ok := strings.CutPrefix(line, "data: "); ok {
			var v approvalView
			_ = json.Unmarshal([]byte(d), &v)
			got = append(got, v)
		}
	}
	if got[0].RuleName != "Guard" || got[1].Comment != "ok" || got[1].DecidedAt == nil || got[1].State != contracts.ApprovalApproved {
		t.Fatalf("%+v", got)
	}
}

func TestApprovalsNewestFirst(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	var ids []string
	for range 3 {
		a, err := e.s.Approvals().Create(ctx, contracts.Approval{Action: "send", RuleID: "r"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, a.ID)
	}
	var page contracts.Page[approvalView]
	if c := e.do("GET", "/api/v1/approvals?limit=2", nil, &page); c != 200 || len(page.Items) != 2 || page.Items[0].ID != ids[2] || page.Items[1].ID != ids[1] || page.NextCursor == "" {
		t.Fatalf("desc %d %+v", c, page)
	}
	if c := e.do("GET", "/api/v1/approvals?limit=2&cursor="+page.NextCursor, nil, &page); c != 200 || len(page.Items) != 1 || page.Items[0].ID != ids[0] {
		t.Fatalf("desc page 2 %d %+v", c, page)
	}
	if c := e.do("GET", "/api/v1/approvals?order=asc", nil, &page); c != 200 || len(page.Items) != 3 || page.Items[0].ID != ids[0] {
		t.Fatalf("asc %d %+v", c, page)
	}
	if c := e.do("GET", "/api/v1/approvals?order=sideways", nil, nil); c != 400 {
		t.Fatalf("bad order %d", c)
	}
	if descKey("AB") <= descKey("AC") == ("AB" <= "AC") {
		t.Fatal("descKey must invert order")
	}
}

func TestRuleInputIgnoresViewFields(t *testing.T) {
	e := newEnv(t)
	var r ruleView
	body := map[string]any{"name": "a", "pattern": "^a", "action": "block", "builtin": true, "vendor": "x", "warning": "w"}
	if c := e.do("POST", "/api/v1/risk-rules", body, &r); c != 201 || r.Builtin || r.Vendor != "" || r.Origin != OriginUser {
		t.Fatalf("create %d %+v", c, r)
	}
	// GET → PUT round trip
	var cur map[string]any
	e.do("GET", "/api/v1/risk-rules/"+r.ID, nil, &cur)
	cur["name"] = "b"
	if c := e.do("PUT", "/api/v1/risk-rules/"+r.ID, cur, &r); c != 200 || r.Name != "b" {
		t.Fatalf("put %d %+v", c, r)
	}
	// vendor rule: view keys alongside enabled are tolerated
	if c := e.do("PATCH", "/api/v1/risk-rules/vendor.cisco.reload", map[string]any{"enabled": false, "builtin": true, "vendor": "cisco"}, &r); c != 200 || r.Enabled {
		t.Fatalf("vendor patch %d %+v", c, r)
	}
	if c := e.do("PATCH", "/api/v1/risk-rules/vendor.cisco.reload", map[string]any{"name": "x"}, nil); c != 400 {
		t.Fatalf("vendor rename %d", c)
	}
}

func TestPolicyListsReturnAllWithoutLimit(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	for i := range 120 {
		_, _ = e.s.rules.Create(ctx, "r", map[string]any{"name": "r", "pattern": "^x" + strings.Repeat("y", i%3), "action": "block"}, true)
	}
	if err := e.s.Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	var page contracts.Page[ruleView]
	if c := e.do("GET", "/api/v1/risk-rules", nil, &page); c != 200 || len(page.Items) != 121 || page.NextCursor != "" {
		t.Fatalf("all %d %d %q", c, len(page.Items), page.NextCursor)
	}
	if c := e.do("GET", "/api/v1/risk-rules?limit=10", nil, &page); c != 200 || len(page.Items) != 10 || page.NextCursor == "" {
		t.Fatalf("limited %d %d", c, len(page.Items))
	}
	if c := e.do("GET", "/api/v1/risk-rules?limit=0", nil, nil); c != 400 {
		t.Fatalf("bad limit %d", c)
	}
}
