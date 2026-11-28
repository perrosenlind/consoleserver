package riskapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

type countReloader struct {
	n   atomic.Int32
	err error
}

func (c *countReloader) ReloadPolicy(context.Context) error { c.n.Add(1); return c.err }

type recNotifier struct {
	mu  sync.Mutex
	got []contracts.Approval
	err error
}

func (n *recNotifier) NotifyDecision(_ context.Context, a contracts.Approval) error {
	n.mu.Lock()
	n.got = append(n.got, a)
	n.mu.Unlock()
	return n.err
}

func vendorRules(context.Context) ([]risk.Rule, error) {
	return []risk.Rule{
		risk.RuleFromContract(contracts.RiskRule{ID: "vendor.cisco.reload", Name: "Reload", Pattern: `^reload\b`, Scope: "vendor:cisco", Action: contracts.RiskApproval, Enabled: true}),
		risk.RuleFromContract(contracts.RiskRule{ID: "", Pattern: "x", Action: contracts.RiskBlock, Enabled: true}),
	}, nil
}

type env struct {
	t   *testing.T
	s   *Service
	srv *httptest.Server
	rl  *countReloader
	nt  *recNotifier
	clk *fakeClock
	src contracts.Source // principal source override (e.g. MCP)
}

func newEnv(t *testing.T, mut ...func(*Deps)) *env {
	t.Helper()
	e := &env{t: t, rl: &countReloader{}, nt: &recNotifier{}, clk: newClock()}
	d := Deps{
		DB: openDB(t), Reloader: e.rl, Notifier: e.nt, VendorRules: vendorRules,
		PluginRules: func(context.Context) ([]risk.Rule, error) { return nil, errors.New("plugin host down") },
		Store:       StoreConfig{PollInterval: 10 * time.Millisecond},
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Clock:       e.clk.Now, StreamKeepalive: 20 * time.Millisecond,
		Resolve: func(_ context.Context, sid, did string) (risk.Target, error) {
			if sid == "bad" {
				return risk.Target{}, contracts.Errf(contracts.ErrNotFound, "session bad not found")
			}
			if sid == "s-cisco" {
				return risk.Target{Vendor: "cisco", Device: "d1"}, nil
			}
			return risk.Target{Device: did}, nil
		},
	}
	for _, m := range mut {
		m(&d)
	}
	s, err := New(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	e.s = s
	mux := http.NewServeMux()
	s.Register(mux)
	var h http.Handler = authz.Middleware(mux)
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if e.src != "" {
			r = r.WithContext(authz.WithPrincipal(r.Context(), contracts.Principal{Name: "agent", Source: e.src}))
			mux.ServeHTTP(w, r)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(e.srv.Close)
	return e
}

func (e *env) do(method, path string, body any, out any) int {
	e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	req.Header.Set("X-CSD-Client", "web")
	if method == http.MethodPatch {
		req.Header.Set("Content-Type", "application/merge-patch+json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			e.t.Fatalf("%s %s: decode %q: %v", method, path, raw, err)
		}
	}
	return resp.StatusCode
}

type errBody struct {
	Error contracts.Error `json:"error"`
}

func TestRiskRuleCRUDAndReload(t *testing.T) {
	e := newEnv(t)
	var r ruleView
	if c := e.do("POST", "/api/v1/risk-rules", map[string]any{"name": "reboot", "pattern": "^reboot", "action": "block", "priority": 5, "description": "no reboots"}, &r); c != 201 {
		t.Fatalf("create %d", c)
	}
	if r.ID == "" || !r.Enabled || r.Scope != "global" || r.Origin != OriginUser || e.rl.n.Load() != 1 {
		t.Fatalf("bad create %+v reloads=%d", r, e.rl.n.Load())
	}
	// Body in DB decodes as risk.Rule with the same id.
	d, _ := e.s.rules.Get(context.Background(), r.ID)
	var rr risk.Rule
	if err := json.Unmarshal(d.Body, &rr); err != nil || rr.ID != r.ID || rr.Pattern != "^reboot" || !rr.Enabled {
		t.Fatalf("db body %s %v", d.Body, err)
	}
	var act ruleView
	e.do("POST", "/api/v1/risk-rules", map[string]any{"name": "apply", "pattern": "action:config\\.apply", "action": "approval"}, &act)
	if act.Kind != risk.MatchAction || act.Pattern != `action:config\.apply` {
		t.Fatalf("action rule %+v", act)
	}
	for _, bad := range []map[string]any{
		{"pattern": "x", "action": "block"},
		{"name": "n", "action": "block"},
		{"name": "n", "pattern": "(", "action": "block"},
		{"name": "n", "pattern": "x", "action": "nope"},
		{"name": "n", "pattern": "x", "action": "block", "scope": "planet:x"},
		{"name": "n", "pattern": "x", "action": "block", "sources": []string{"ALIEN"}},
		{"name": "n", "pattern": "x", "action": "block", "maintenance_window": "nope"},
		{"name": "n", "pattern": "x", "action": "block", "kind": 7},
		{"name": "n", "pattern": "x", "action": "block", "bogus": 1},
	} {
		if c := e.do("POST", "/api/v1/risk-rules", bad, nil); c != 400 {
			t.Fatalf("%v → %d", bad, c)
		}
	}
	var page contracts.Page[RiskRule]
	e.do("GET", "/api/v1/risk-rules", nil, &page)
	if len(page.Items) != 3 {
		t.Fatalf("list %d", len(page.Items))
	}
	e.do("GET", "/api/v1/risk-rules?origin=vendor", nil, &page)
	if len(page.Items) != 1 || page.Items[0].ID != "vendor.cisco.reload" {
		t.Fatalf("vendor list %+v", page.Items)
	}
	if c := e.do("GET", "/api/v1/risk-rules?limit=0", nil, nil); c != 400 {
		t.Fatal("bad limit")
	}
	var got RiskRule
	if c := e.do("GET", "/api/v1/risk-rules/"+r.ID, nil, &got); c != 200 || got.Description != "no reboots" {
		t.Fatalf("get %d %+v", c, got)
	}
	if c := e.do("GET", "/api/v1/risk-rules/nope", nil, nil); c != 404 {
		t.Fatal("get missing")
	}
	before := e.rl.n.Load()
	got = RiskRule{}
	if c := e.do("PATCH", "/api/v1/risk-rules/"+r.ID, map[string]any{"enabled": false, "description": nil}, &got); c != 200 || got.Enabled || got.Description != "" {
		t.Fatalf("patch %d %+v", c, got)
	}
	if c := e.do("PUT", "/api/v1/risk-rules/"+r.ID, map[string]any{"name": "reboot2", "pattern": "^reboot", "action": "approval", "enabled": true}, &got); c != 200 || got.Name != "reboot2" || got.Action != contracts.RiskApproval {
		t.Fatalf("put %d %+v", c, got)
	}
	if c := e.do("PUT", "/api/v1/risk-rules/"+r.ID, map[string]any{"name": "x", "pattern": "(", "action": "block"}, nil); c != 400 {
		t.Fatal("put invalid")
	}
	if c := e.do("PUT", "/api/v1/risk-rules/nope", map[string]any{"name": "x", "pattern": "x", "action": "block"}, nil); c != 404 {
		t.Fatal("put missing")
	}
	if c := e.do("PATCH", "/api/v1/risk-rules/nope", map[string]any{}, nil); c != 404 {
		t.Fatal("patch missing")
	}
	if c := e.do("PATCH", "/api/v1/risk-rules/"+r.ID, map[string]any{"bogus": 1}, nil); c != 400 {
		t.Fatal("patch unknown field")
	}
	if c := e.do("PUT", "/api/v1/risk-rules/"+r.ID, "", nil); c != 400 {
		t.Fatal("put empty")
	}
	if e.rl.n.Load() != before+2 {
		t.Fatalf("reloads after updates: %d", e.rl.n.Load()-before)
	}
	// Vendor rule: only enabled patchable; override row stored; delete reverts.
	if c := e.do("PATCH", "/api/v1/risk-rules/vendor.cisco.reload", map[string]any{"pattern": "x"}, nil); c != 400 {
		t.Fatal("vendor pattern patch allowed")
	}
	if c := e.do("PUT", "/api/v1/risk-rules/vendor.cisco.reload", map[string]any{"name": "Reload", "pattern": "y", "action": "block"}, nil); c != 400 {
		t.Fatal("vendor put allowed")
	}
	if c := e.do("DELETE", "/api/v1/risk-rules/vendor.cisco.reload", nil, nil); c != 409 {
		t.Fatal("vendor delete without override")
	}
	if c := e.do("PATCH", "/api/v1/risk-rules/vendor.cisco.reload", map[string]any{"enabled": false}, &got); c != 200 || got.Enabled {
		t.Fatalf("vendor disable %d %+v", c, got)
	}
	if vr := vendorRow(t, e); vr.Enabled || vr.ID != "vendor.cisco.reload" || vr.Pattern != `^reload\b` {
		t.Fatalf("vendor row after disable %+v", vr)
	}
	if c := e.do("PATCH", "/api/v1/risk-rules/vendor.cisco.reload", map[string]any{"enabled": false}, &got); c != 200 {
		t.Fatal("vendor disable again")
	}
	e.do("GET", "/api/v1/risk-rules", nil, &page)
	if len(page.Items) != 3 {
		t.Fatalf("override row listed: %d", len(page.Items))
	}
	if c := e.do("DELETE", "/api/v1/risk-rules/vendor.cisco.reload", nil, nil); c != 204 {
		t.Fatal("vendor revert")
	}
	e.do("GET", "/api/v1/risk-rules/vendor.cisco.reload", nil, &got)
	if !got.Enabled {
		t.Fatal("revert did not re-enable")
	}
	if vr := vendorRow(t, e); !vr.Enabled {
		t.Fatal("row not reverted")
	}
	before = e.rl.n.Load()
	if c := e.do("DELETE", "/api/v1/risk-rules/"+r.ID, nil, nil); c != 204 || e.rl.n.Load() != before+1 {
		t.Fatal("delete")
	}
	if c := e.do("DELETE", "/api/v1/risk-rules/"+r.ID, nil, nil); c != 404 {
		t.Fatal("delete twice")
	}
	// Reload failure is a warning, not an error.
	e.rl.err = errors.New("broker down")
	var w ruleView
	if c := e.do("POST", "/api/v1/risk-rules", map[string]any{"name": "n", "pattern": "x", "action": "block"}, &w); c != 201 || !strings.Contains(w.Warning, "broker down") {
		t.Fatalf("warning %d %q", c, w.Warning)
	}
	var wr warningResp
	if c := e.do("DELETE", "/api/v1/risk-rules/"+w.ID, nil, &wr); c != 200 || wr.Warning == "" {
		t.Fatal("delete warning")
	}
}

func TestEvaluate(t *testing.T) {
	e := newEnv(t)
	var r ruleView
	e.do("POST", "/api/v1/risk-rules", map[string]any{"name": "erase", "pattern": "^erase", "action": "block"}, &r)
	e.do("POST", "/api/v1/risk-rules", map[string]any{"name": "dev-allow", "pattern": "^erase", "action": "allow", "scope": "device:d9"}, nil)
	e.do("POST", "/api/v1/risk-rules", map[string]any{"name": "mcp-only", "pattern": "^show", "action": "approval", "sources": []string{"MCP"}}, nil)
	e.do("POST", "/api/v1/risk-rules", map[string]any{"name": "apply", "pattern": "action:config\\.apply", "action": "approval"}, nil)
	cases := []struct {
		req    map[string]any
		action contracts.RiskAction
		n      int
	}{
		{map[string]any{"text": "erase startup", "source": "WEB"}, contracts.RiskBlock, 1},
		{map[string]any{"text": "show ver\rerase x\n", "source": "REST"}, contracts.RiskBlock, 1},
		{map[string]any{"text": "erase x", "device_id": "d9"}, contracts.RiskAllow, 2},
		{map[string]any{"text": "reload", "session_id": "s-cisco"}, contracts.RiskApproval, 1},
		{map[string]any{"text": "reload", "vendor": "cisco", "profile": "p"}, contracts.RiskApproval, 1},
		{map[string]any{"text": "show run", "source": "MCP"}, contracts.RiskApproval, 1},
		{map[string]any{"text": "show run", "source": "WEB"}, contracts.RiskAllow, 0},
		{map[string]any{"text": "config.apply", "kind": "action"}, contracts.RiskApproval, 1},
		{map[string]any{"text": ""}, contracts.RiskAllow, 0},
	}
	for _, tc := range cases {
		var res EvalResult
		if c := e.do("POST", "/api/v1/risk-rules/evaluate", tc.req, &res); c != 200 || res.Action != tc.action || len(res.MatchedRules) != tc.n {
			t.Fatalf("%v → %d %+v", tc.req, c, res)
		}
	}
	for _, bad := range []map[string]any{
		{"text": "x", "source": "ALIEN"}, {"text": "x", "kind": "weird"}, {"text": strings.Repeat("a", maxEvalText+1)},
	} {
		if c := e.do("POST", "/api/v1/risk-rules/evaluate", bad, nil); c != 400 {
			t.Fatalf("%v → %d", bad, c)
		}
	}
	if c := e.do("POST", "/api/v1/risk-rules/evaluate", map[string]any{"text": "x", "session_id": "bad"}, nil); c != 404 {
		t.Fatal("resolver error")
	}
	if len(e.s.Matches(risk.MatchLine, "erase", risk.Target{Profile: "p"}, contracts.SourceWeb)) != 1 {
		t.Fatal("matches")
	}
	if scopeApplies("planet:x", risk.Target{}) || !scopeApplies("profile:p", risk.Target{Profile: "p"}) {
		t.Fatal("scopeApplies")
	}
}

func TestWindowsAndGating(t *testing.T) {
	e := newEnv(t)
	// Clock: Monday 2026-01-05 12:00 UTC.
	var open, closed windowResp
	if c := e.do("POST", "/api/v1/maintenance-windows", map[string]any{"name": "mon", "weekly": []map[string]any{{"days": []int{1}, "start": "10:00", "end": "14:00"}}}, &open); c != 201 || !open.Active || !open.Enabled {
		t.Fatalf("create %d %+v", c, open)
	}
	e.do("POST", "/api/v1/maintenance-windows", map[string]any{"name": "sat", "tz": "Europe/Stockholm", "weekly": []map[string]any{{"days": []int{6}, "start": "22:00", "end": "06:00"}}}, &closed)
	if closed.Active {
		t.Fatal("sat active on monday")
	}
	for _, bad := range []map[string]any{
		{"weekly": []map[string]any{}},
		{"name": "x", "tz": "Mars/Base"},
		{"name": "x", "weekly": []map[string]any{{"days": []int{1}, "start": "25:00", "end": "26:00"}}},
	} {
		if c := e.do("POST", "/api/v1/maintenance-windows", bad, nil); c != 400 {
			t.Fatalf("%v → %d", bad, c)
		}
	}
	var page contracts.Page[Window]
	e.do("GET", "/api/v1/maintenance-windows", nil, &page)
	if len(page.Items) != 2 {
		t.Fatal("list")
	}
	e.do("GET", "/api/v1/maintenance-windows/active", nil, &page)
	if len(page.Items) != 1 || page.Items[0].ID != open.ID {
		t.Fatalf("active %+v", page.Items)
	}
	// Rule gated by the open window pre-authorizes an approval rule.
	e.do("POST", "/api/v1/risk-rules", map[string]any{"name": "reboot", "pattern": "^reboot", "action": "approval"}, nil)
	var gate ruleView
	e.do("POST", "/api/v1/risk-rules", map[string]any{"name": "mw", "pattern": "^reboot", "action": "allow", "maintenance_window": open.ID}, &gate)
	var res EvalResult
	e.do("POST", "/api/v1/risk-rules/evaluate", map[string]any{"text": "reboot"}, &res)
	if res.Action != contracts.RiskAllow || res.Window != open.ID {
		t.Fatalf("gated %+v", res)
	}
	// Disabling the window closes it but keeps the rule valid.
	var w Window
	if c := e.do("PATCH", "/api/v1/maintenance-windows/"+open.ID, map[string]any{"enabled": false}, &w); c != 200 || w.Active {
		t.Fatalf("disable %d %+v", c, w)
	}
	e.do("POST", "/api/v1/risk-rules/evaluate", map[string]any{"text": "reboot"}, &res)
	if res.Action != contracts.RiskApproval {
		t.Fatalf("after disable %+v", res)
	}
	if c := e.do("GET", "/api/v1/maintenance-windows/"+open.ID, nil, &w); c != 200 || w.Name != "mon" {
		t.Fatal("get")
	}
	if c := e.do("PUT", "/api/v1/maintenance-windows/"+open.ID, map[string]any{"name": "mon2", "enabled": true, "one_off": []map[string]any{{"start": "2026-01-05T00:00:00Z", "end": "2026-01-06T00:00:00Z"}}}, &w); c != 200 || !w.Active || w.Name != "mon2" {
		t.Fatalf("put %d %+v", c, w)
	}
	if c := e.do("PUT", "/api/v1/maintenance-windows/"+open.ID, map[string]any{"name": ""}, nil); c != 400 {
		t.Fatal("put invalid")
	}
	if c := e.do("DELETE", "/api/v1/maintenance-windows/"+open.ID, nil, nil); c != 409 {
		t.Fatal("delete referenced")
	}
	for _, p := range []string{"GET", "PUT", "PATCH", "DELETE"} {
		if c := e.do(p, "/api/v1/maintenance-windows/nope", map[string]any{"name": "x"}, nil); c != 404 {
			t.Fatalf("%s missing → %d", p, c)
		}
	}
	if c := e.do("PATCH", "/api/v1/maintenance-windows/"+open.ID, map[string]any{"tz": "Mars/Base"}, nil); c != 400 {
		t.Fatal("patch invalid")
	}
	e.do("DELETE", "/api/v1/risk-rules/"+gate.ID, nil, nil)
	before := e.rl.n.Load()
	if c := e.do("DELETE", "/api/v1/maintenance-windows/"+open.ID, nil, nil); c != 204 || e.rl.n.Load() != before+1 {
		t.Fatal("delete")
	}
}

func TestRedactionRules(t *testing.T) {
	e := newEnv(t, func(d *Deps) {
		d.VendorRedaction = func(context.Context) ([]contracts.RedactionRule, error) {
			return []contracts.RedactionRule{{ID: "v1", Name: "community", Pattern: `snmp-server community (\S+)`, Scope: "vendor:cisco", Enabled: true}, {ID: "bad", Name: "b", Pattern: "("}}, nil
		}
	})
	var r redactionResp
	if c := e.do("POST", "/api/v1/redaction-rules", map[string]any{"name": "token", "pattern": `zork=(\S+)`, "description": "api tokens"}, &r); c != 201 || r.ID == "" || !r.Enabled || e.rl.n.Load() != 1 {
		t.Fatalf("create %d %+v", c, r)
	}
	for _, bad := range []map[string]any{{"pattern": "x"}, {"name": "x"}, {"name": "x", "pattern": "("}, {"name": "x", "pattern": "x", "scope": "device:1"}} {
		if c := e.do("POST", "/api/v1/redaction-rules", bad, nil); c != 400 {
			t.Fatalf("%v → %d", bad, c)
		}
	}
	var out redactTestResp
	e.do("POST", "/api/v1/redaction-rules/test", map[string]any{"text": "x zork=abc y"}, &out)
	if !out.Changed || strings.Contains(out.Redacted, "abc") {
		t.Fatalf("redact %+v", out)
	}
	e.do("POST", "/api/v1/redaction-rules/test", map[string]any{"text": "snmp-server community s3cret", "vendor": "cisco"}, &out)
	if strings.Contains(out.Redacted, "s3cret") {
		t.Fatalf("vendor redaction %+v", out)
	}
	if c := e.do("POST", "/api/v1/redaction-rules/test", map[string]any{"text": strings.Repeat("a", maxEvalText+1)}, nil); c != 400 {
		t.Fatal("too long")
	}
	var page contracts.Page[RedactionRule]
	e.do("GET", "/api/v1/redaction-rules", nil, &page)
	if len(page.Items) != 1 {
		t.Fatal("list")
	}
	var got RedactionRule
	if c := e.do("GET", "/api/v1/redaction-rules/"+r.ID, nil, &got); c != 200 || got.Description != "api tokens" {
		t.Fatal("get")
	}
	if c := e.do("PATCH", "/api/v1/redaction-rules/"+r.ID, map[string]any{"enabled": false}, &got); c != 200 || got.Enabled {
		t.Fatal("patch")
	}
	e.do("POST", "/api/v1/redaction-rules/test", map[string]any{"text": "zork=abc"}, &out)
	if out.Changed {
		t.Fatal("disabled rule applied")
	}
	if c := e.do("PUT", "/api/v1/redaction-rules/"+r.ID, map[string]any{"name": "tok", "pattern": `tok=(\S+)`, "enabled": true}, &got); c != 200 || got.Name != "tok" {
		t.Fatal("put")
	}
	if c := e.do("PUT", "/api/v1/redaction-rules/"+r.ID, map[string]any{"name": "tok", "pattern": "("}, nil); c != 400 {
		t.Fatal("put invalid")
	}
	if c := e.do("PATCH", "/api/v1/redaction-rules/"+r.ID, "{", nil); c != 400 {
		t.Fatal("patch bad json")
	}
	for _, p := range []string{"GET", "PUT", "PATCH", "DELETE"} {
		if c := e.do(p, "/api/v1/redaction-rules/nope", map[string]any{"name": "x", "pattern": "x"}, nil); c != 404 {
			t.Fatalf("%s missing → %d", p, c)
		}
	}
	if c := e.do("DELETE", "/api/v1/redaction-rules/"+r.ID, nil, nil); c != 204 {
		t.Fatal("delete")
	}
	if e.s.Redaction() == nil {
		t.Fatal("ruleset")
	}
}

func TestApprovalsHTTP(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	st := e.s.Approvals()
	a, _ := st.Create(ctx, contracts.Approval{Source: contracts.SourceMCP, DeviceID: "d1", SessionID: "s1", Action: "send", RuleID: "r"})
	b, _ := st.Create(ctx, contracts.Approval{Source: contracts.SourceREST, DeviceID: "d2", Action: "config.apply", RuleID: "r"})
	var page contracts.Page[contracts.Approval]
	for q, n := range map[string]int{"": 2, "?state=pending": 2, "?source=MCP": 1, "?device_id=d2": 1, "?session_id=s1": 1, "?state=approved": 0, "?limit=1": 1} {
		if c := e.do("GET", "/api/v1/approvals"+q, nil, &page); c != 200 || len(page.Items) != n {
			t.Fatalf("%q → %d %d", q, c, len(page.Items))
		}
	}
	if c := e.do("GET", "/api/v1/approvals?state=weird", nil, nil); c != 400 {
		t.Fatal("bad state")
	}
	var got contracts.Approval
	if c := e.do("GET", "/api/v1/approvals/"+a.ID, nil, &got); c != 200 || got.ID != a.ID {
		t.Fatal("get")
	}
	if c := e.do("GET", "/api/v1/approvals/nope", nil, nil); c != 404 {
		t.Fatal("get missing")
	}
	// MCP principals may not decide (ADR-024).
	e.src = contracts.SourceMCP
	var eb errBody
	if c := e.do("POST", "/api/v1/approvals/"+a.ID+"/approve", nil, &eb); c != 403 || eb.Error.Code != contracts.ErrForbidden {
		t.Fatalf("mcp approve %d %+v", c, eb)
	}
	if c := e.do("POST", "/api/v1/approvals/"+a.ID+"/deny", nil, nil); c != 403 {
		t.Fatal("mcp deny")
	}
	e.src = ""
	var ar approvalView
	if c := e.do("POST", "/api/v1/approvals/"+a.ID+"/approve", map[string]any{"comment": "go"}, &ar); c != 200 || ar.State != contracts.ApprovalApproved || ar.DecidedBy != "anonymous@WEB" || ar.Comment != "go" || ar.DecidedAt == nil || ar.Context != nil {
		t.Fatalf("approve %d %+v", c, ar)
	}
	if c := e.do("POST", "/api/v1/approvals/"+a.ID+"/deny", nil, nil); c != 409 {
		t.Fatal("deny decided")
	}
	if c := e.do("POST", "/api/v1/approvals/"+b.ID+"/deny", map[string]any{"bogus": 1}, nil); c != 400 {
		t.Fatal("bad body")
	}
	if c := e.do("POST", "/api/v1/approvals/"+b.ID+"/deny", map[string]any{"comment": strings.Repeat("c", 5000)}, nil); c != 400 {
		t.Fatal("long comment")
	}
	e.nt.err = errors.New("broker gone")
	if c := e.do("POST", "/api/v1/approvals/"+b.ID+"/deny", nil, &ar); c != 200 || ar.State != contracts.ApprovalDenied || ar.Warning == "" {
		t.Fatalf("deny %d %+v", c, ar)
	}
	e.nt.mu.Lock()
	if len(e.nt.got) != 2 {
		t.Fatalf("notifier calls %d", len(e.nt.got))
	}
	e.nt.mu.Unlock()
	if DecidedBy(contracts.Principal{Source: contracts.SourceREST}) != "anonymous@REST" {
		t.Fatal("DecidedBy")
	}
}

func TestPendingCount(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	var cr countResp
	if c := e.do("GET", "/api/v1/approvals/pending-count", nil, &cr); c != 200 || cr.Count != 0 {
		t.Fatal("count")
	}
	for _, q := range []string{"?wait=x", "?wait=-1s", "?since_count=-1", "?since_count=a"} {
		if c := e.do("GET", "/api/v1/approvals/pending-count"+q, nil, nil); c != 400 {
			t.Fatalf("%s accepted", q)
		}
	}
	// Differs from since_count → immediate.
	if c := e.do("GET", "/api/v1/approvals/pending-count?wait=10s&since_count=3", nil, &cr); c != 200 || cr.Count != 0 {
		t.Fatal("immediate")
	}
	// Long poll returns on change.
	go func() {
		time.Sleep(50 * time.Millisecond)
		_, _ = e.s.Approvals().Create(ctx, contracts.Approval{RuleID: "r"})
	}()
	start := time.Now()
	e.do("GET", "/api/v1/approvals/pending-count?wait=10s&since_count=0", nil, &cr)
	if cr.Count != 1 || time.Since(start) > 5*time.Second {
		t.Fatalf("long poll %+v", cr)
	}
	// Times out unchanged.
	e.do("GET", "/api/v1/approvals/pending-count?wait=30ms&since_count=1", nil, &cr)
	if cr.Count != 1 {
		t.Fatal("timeout")
	}
}

func TestApprovalStream(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", e.srv.URL+"/api/v1/approvals/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal("content type")
	}
	rd := bufio.NewReader(resp.Body)
	for e.s.hub.count() == 0 {
		time.Sleep(time.Millisecond)
	}
	a, _ := e.s.Approvals().Create(context.Background(), contracts.Approval{RuleID: "r", Action: "send"})
	_, _ = e.s.Approvals().Approve(context.Background(), a.ID, "x@WEB")
	var events []contracts.Approval
	keep := false
	deadline := time.After(5 * time.Second)
	for len(events) < 2 || !keep {
		select {
		case <-deadline:
			t.Fatalf("events %d keepalive %v", len(events), keep)
		default:
		}
		line, err := rd.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(line, ": keepalive") {
			keep = true
		}
		if d, ok := strings.CutPrefix(line, "data: "); ok {
			var ap contracts.Approval
			_ = json.Unmarshal([]byte(d), &ap)
			events = append(events, ap)
		}
	}
	if events[0].State != contracts.ApprovalPending || events[1].State != contracts.ApprovalApproved {
		t.Fatalf("events %+v", events)
	}
}

func TestStreamOverflowAndLimits(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.StreamQueue = 1; d.MaxStreams = 1 })
	rec := &flushRecorder{ResponseRecorder: httptest.NewRecorder()}
	req := httptest.NewRequest("GET", "/api/v1/approvals/stream", nil)
	done := make(chan struct{})
	go func() { e.s.streamApprovals(rec, req); close(done) }()
	for e.s.hub.count() == 0 {
		time.Sleep(time.Millisecond)
	}
	// Second stream refused.
	r2 := httptest.NewRecorder()
	e.s.streamApprovals(r2, httptest.NewRequest("GET", "/api/v1/approvals/stream", nil))
	if r2.Code != http.StatusTooManyRequests {
		t.Fatalf("second stream %d", r2.Code)
	}
	for i := 0; i < 5; i++ {
		e.s.hub.publish(contracts.Approval{ID: "x"})
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stream did not close on overflow")
	}
	if !strings.Contains(rec.body(), "event: overflow") {
		t.Fatalf("no overflow event: %q", rec.body())
	}
	// No flusher → unavailable.
	nf := &noFlush{h: http.Header{}}
	e.s.streamApprovals(nf, httptest.NewRequest("GET", "/api/v1/approvals/stream", nil))
	if nf.code != http.StatusServiceUnavailable {
		t.Fatalf("no flusher %d", nf.code)
	}
}

type flushRecorder struct {
	*httptest.ResponseRecorder
	mu sync.Mutex
}

func (f *flushRecorder) Write(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ResponseRecorder.Write(b)
}
func (f *flushRecorder) Flush() {}
func (f *flushRecorder) body() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Body.String()
}

type noFlush struct {
	h    http.Header
	code int
}

func (n *noFlush) Header() http.Header         { return n.h }
func (n *noFlush) Write(b []byte) (int, error) { return len(b), nil }
func (n *noFlush) WriteHeader(c int)           { n.code = c }

func TestAuthzDenied(t *testing.T) {
	e := newEnv(t, func(d *Deps) {
		d.Authz = authz.Func(func(contracts.Principal, string, string) error {
			return contracts.Errf(contracts.ErrForbidden, "no")
		})
	})
	paths := [][2]string{
		{"GET", "/api/v1/risk-rules"}, {"POST", "/api/v1/risk-rules"}, {"POST", "/api/v1/risk-rules/evaluate"},
		{"GET", "/api/v1/risk-rules/x"}, {"PUT", "/api/v1/risk-rules/x"}, {"PATCH", "/api/v1/risk-rules/x"}, {"DELETE", "/api/v1/risk-rules/x"},
		{"GET", "/api/v1/redaction-rules"}, {"POST", "/api/v1/redaction-rules"}, {"POST", "/api/v1/redaction-rules/test"},
		{"GET", "/api/v1/redaction-rules/x"}, {"PUT", "/api/v1/redaction-rules/x"}, {"PATCH", "/api/v1/redaction-rules/x"}, {"DELETE", "/api/v1/redaction-rules/x"},
		{"GET", "/api/v1/maintenance-windows"}, {"POST", "/api/v1/maintenance-windows"}, {"GET", "/api/v1/maintenance-windows/active"},
		{"GET", "/api/v1/maintenance-windows/x"}, {"PUT", "/api/v1/maintenance-windows/x"}, {"PATCH", "/api/v1/maintenance-windows/x"}, {"DELETE", "/api/v1/maintenance-windows/x"},
		{"GET", "/api/v1/approvals"}, {"GET", "/api/v1/approvals/stream"}, {"GET", "/api/v1/approvals/pending-count"},
		{"GET", "/api/v1/approvals/x"}, {"POST", "/api/v1/approvals/x/approve"}, {"POST", "/api/v1/approvals/x/deny"},
	}
	for _, p := range paths {
		if c := e.do(p[0], p[1], nil, nil); c != 403 {
			t.Fatalf("%s %s → %d", p[0], p[1], c)
		}
	}
}

func TestBadBodies(t *testing.T) {
	e := newEnv(t)
	for _, p := range [][2]string{
		{"POST", "/api/v1/risk-rules"}, {"POST", "/api/v1/risk-rules/evaluate"}, {"POST", "/api/v1/redaction-rules"},
		{"POST", "/api/v1/redaction-rules/test"}, {"POST", "/api/v1/maintenance-windows"},
		{"PUT", "/api/v1/redaction-rules/x"}, {"PUT", "/api/v1/maintenance-windows/x"},
	} {
		if c := e.do(p[0], p[1], "{", nil); c != 400 {
			t.Fatalf("%s %s → %d", p[0], p[1], c)
		}
	}
	for _, p := range []string{"/api/v1/risk-rules", "/api/v1/redaction-rules", "/api/v1/maintenance-windows", "/api/v1/maintenance-windows/active", "/api/v1/approvals"} {
		if c := e.do("GET", p+"?cursor=***", nil, nil); c != 400 {
			t.Fatalf("%s bad cursor → %d", p, c)
		}
	}
}

// vendorRow returns the materialized vendor rule row as the broker sees it.
func vendorRow(t *testing.T, e *env) risk.Rule {
	t.Helper()
	p, err := e.s.rules.List(context.Background(), db.DocListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var found []risk.Rule
	for _, d := range p.Items {
		var r risk.Rule
		if err := json.Unmarshal(d.Body, &r); err != nil {
			t.Fatal(err)
		}
		if r.ID == "vendor.cisco.reload" {
			found = append(found, r)
		}
	}
	if len(found) != 1 {
		t.Fatalf("vendor rows %d", len(found))
	}
	return found[0]
}

func TestSourceRulesMaterialized(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if vr := vendorRow(t, e); !vr.Enabled || vr.Scope != "vendor:cisco" || vr.Action != contracts.RiskApproval {
		t.Fatalf("row %+v", vr)
	}
	d0, _ := e.s.rules.List(ctx, db.DocListOptions{})
	// Rebuild without changes does not rewrite the row.
	if err := e.s.Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	d1, _ := e.s.rules.List(ctx, db.DocListOptions{})
	if len(d0.Items) != 1 || !d0.Items[0].UpdatedAt.Equal(d1.Items[0].UpdatedAt) {
		t.Fatal("row churned")
	}
	// A duplicate row is collapsed; a rule the source dropped is deleted.
	_, _ = e.s.rules.Create(ctx, "dup", map[string]any{"id": "vendor.cisco.reload", "origin": "vendor", "name": "x", "pattern": "x", "action": "block"}, true)
	_, _ = e.s.rules.Create(ctx, "gone", map[string]any{"id": "vendor.cisco.gone", "origin": "vendor", "name": "g", "pattern": "g", "action": "block"}, true)
	if err := e.s.Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	vendorRow(t, e)
	if _, err := e.s.Rule("vendor.cisco.gone"); code(err) != contracts.ErrNotFound {
		t.Fatal("stale source rule kept")
	}
	// A failing source keeps its last rows in force.
	_, _ = e.s.rules.Create(ctx, "p", map[string]any{"id": "plugin.x.r", "origin": "plugin", "name": "p", "pattern": "^p", "action": "block"}, true)
	if err := e.s.Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	if r, err := e.s.Rule("plugin.x.r"); err != nil || r.Origin != OriginPlugin {
		t.Fatalf("plugin row dropped %v", err)
	}
	if d := e.s.Engine().Evaluate(risk.Input{Text: "pwn"}); d.Verdict != risk.Block {
		t.Fatalf("plugin rule not enforced %+v", d)
	}
}
