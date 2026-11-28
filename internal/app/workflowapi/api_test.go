package workflowapi

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/macro"
	"github.com/perrosenlind/consoleserver/internal/app/macro/macrotest"
	"github.com/perrosenlind/consoleserver/internal/app/schedule"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestNewValidation(t *testing.T) {
	e := newEnv(t)
	full := Deps{Engine: e.engine, Workflows: e.stores.Workflows, Macros: e.stores.Macros, MacroRunner: &macro.Runner{Broker: e.broker}, Scheduler: e.sched}
	for name, mod := range map[string]func(*Deps){
		"engine":    func(d *Deps) { d.Engine = nil },
		"workflows": func(d *Deps) { d.Workflows = nil },
		"macros":    func(d *Deps) { d.Macros = nil },
		"runner":    func(d *Deps) { d.MacroRunner = nil },
		"scheduler": func(d *Deps) { d.Scheduler = nil },
	} {
		d := full
		mod(&d)
		if _, err := New(d); err == nil {
			t.Errorf("%s: missing dep accepted", name)
		}
	}
	h, err := New(full)
	if err != nil || h.log == nil || h.d.MaxConcurrentMacroRuns != DefaultMaxConcurrentMacroRuns {
		t.Fatalf("defaults: %v", err)
	}
	h.Close()
}

func TestWorkflowCRUD(t *testing.T) {
	e := newEnv(t)
	r := e.do("POST", "/api/v1/workflows", simpleWorkflow("wf-a"))
	e.expect(r, http.StatusCreated)
	if r.Header().Get("Location") != "/api/v1/workflows/wf-a" || r.Header().Get("ETag") != `"1"` {
		t.Fatalf("headers %v", r.Header())
	}
	body := r.m(t)
	if body["enabled"] != true || body["version"] != float64(1) {
		t.Fatalf("create body %v", body)
	}
	// Generated id.
	gen := simpleWorkflow("")
	delete(gen, "id")
	r = e.do("POST", "/api/v1/workflows", gen)
	e.expect(r, http.StatusCreated)
	genID := r.m(t)["id"].(string)
	if !strings.HasPrefix(genID, "wf-") {
		t.Fatalf("generated id %q", genID)
	}
	// Errors.
	e.expect(e.do("POST", "/api/v1/workflows", simpleWorkflow("wf-a")), http.StatusConflict)
	e.expect(e.do("POST", "/api/v1/workflows", map[string]any{"name": "x", "steps": []any{}, "bogus": 1}), http.StatusBadRequest)
	bad := e.do("POST", "/api/v1/workflows", map[string]any{"id": "wf-bad", "name": "x", "steps": []any{map[string]any{"id": "s", "type": "nope"}}})
	e.expect(bad, http.StatusBadRequest)
	if bad.code(t) != "invalid_argument" || !strings.Contains(bad.Body.String(), "problems") {
		t.Fatalf("validation error %s", bad.Body.String())
	}

	// Get by id and name.
	e.expect(e.do("GET", "/api/v1/workflows/wf-a", nil), http.StatusOK)
	r = e.do("GET", "/api/v1/workflows/name:Simple%20wf-a", nil)
	e.expect(r, http.StatusOK)
	if r.m(t)["id"] != "wf-a" {
		t.Fatal("name lookup")
	}
	nf := e.do("GET", "/api/v1/workflows/nope", nil)
	e.expect(nf, http.StatusNotFound)
	if !strings.Contains(nf.Body.String(), `"resource":"workflow"`) {
		t.Fatalf("not found shape %s", nf.Body.String())
	}

	// List with paging and q.
	r = e.do("GET", "/api/v1/workflows?limit=1", nil)
	e.expect(r, http.StatusOK)
	var page contracts.Page[WorkflowSummary]
	r.json(t, &page)
	if len(page.Items) != 1 || page.NextCursor == "" || page.Items[0].StepCount != 1 {
		t.Fatalf("page %+v", page)
	}
	r = e.do("GET", "/api/v1/workflows?cursor="+page.NextCursor, nil)
	page = contracts.Page[WorkflowSummary]{}
	r.json(t, &page)
	if len(page.Items) != 1 || page.NextCursor != "" {
		t.Fatalf("page2 %+v", page)
	}
	r = e.do("GET", "/api/v1/workflows?q=nomatch", nil)
	r.json(t, &page)
	if len(page.Items) != 0 {
		t.Fatal("q filter")
	}
	e.expect(e.do("GET", "/api/v1/workflows?bogus=1", nil), http.StatusBadRequest)
	e.expect(e.do("GET", "/api/v1/workflows?limit=0", nil), http.StatusBadRequest)

	// PUT round-trips the GET body.
	var view map[string]any
	e.do("GET", "/api/v1/workflows/wf-a", nil).json(t, &view)
	view["description"] = "updated"
	r = e.do("PUT", "/api/v1/workflows/wf-a", view, "If-Match", `"1"`)
	e.expect(r, http.StatusOK)
	if r.m(t)["version"] != float64(2) || r.Header().Get("ETag") != `"2"` {
		t.Fatalf("put %s", r.Body.String())
	}
	stale := e.do("PUT", "/api/v1/workflows/wf-a", view, "If-Match", `"1"`)
	e.expect(stale, http.StatusPreconditionFailed)
	if stale.code(t) != "conflict" {
		t.Fatal("412 code")
	}
	view["id"] = "other"
	e.expect(e.do("PUT", "/api/v1/workflows/wf-a", view), http.StatusBadRequest)
	e.expect(e.do("PUT", "/api/v1/workflows/wf-a", "{"), http.StatusBadRequest)
	e.expect(e.do("PUT", "/api/v1/workflows/nope", view), http.StatusNotFound)

	// PATCH: merge patch, disable.
	r = e.do("PATCH", "/api/v1/workflows/wf-a", map[string]any{"enabled": false, "ui": map[string]any{"x": 1}})
	e.expect(r, http.StatusOK)
	m := r.m(t)
	if m["enabled"] != false || m["description"] != "updated" || m["version"] != float64(3) {
		t.Fatalf("patch %v", m)
	}
	r = e.do("PATCH", "/api/v1/workflows/wf-a", map[string]any{"description": nil, "enabled": true})
	if m = r.m(t); m["description"] != nil || m["enabled"] != true {
		t.Fatalf("patch null %v", m)
	}
	e.expect(e.do("PATCH", "/api/v1/workflows/wf-a", "[1]"), http.StatusBadRequest)
	e.expect(e.do("PATCH", "/api/v1/workflows/wf-a", map[string]any{"bogus": 1}), http.StatusBadRequest)
	e.expect(e.do("PATCH", "/api/v1/workflows/wf-a", map[string]any{"steps": []any{}}), http.StatusBadRequest)
	e.expect(e.do("PATCH", "/api/v1/workflows/wf-a", map[string]any{"description": "x"}, "If-Match", `"1"`), http.StatusPreconditionFailed)

	// DELETE: in use by a schedule → 409, then 204.
	sc := e.do("POST", "/api/v1/schedules", map[string]any{"name": "s", "workflow_id": "wf-a", "kind": "interval", "every": "1h",
		"inputs": map[string]any{"host": "192.0.2.10"}})
	e.expect(sc, http.StatusCreated)
	e.expect(e.do("DELETE", "/api/v1/workflows/wf-a", nil), http.StatusConflict)
	e.expect(e.do("DELETE", "/api/v1/schedules/"+sc.m(t)["id"].(string), nil), http.StatusNoContent)
	e.expect(e.do("DELETE", "/api/v1/workflows/wf-a", nil, "If-Match", `"99"`), http.StatusPreconditionFailed)
	e.expect(e.do("DELETE", "/api/v1/workflows/wf-a", nil), http.StatusNoContent)
	e.expect(e.do("DELETE", "/api/v1/workflows/wf-a", nil), http.StatusNotFound)
}

func TestWorkflowValidateSchemaNodes(t *testing.T) {
	e := newEnv(t)
	e.createWorkflow(simpleWorkflow("wf-a"))
	r := e.do("POST", "/api/v1/workflows/validate", simpleWorkflow("wf-x"))
	var v ValidationResult
	r.json(t, &v)
	if !v.Valid || len(v.Errors) != 0 {
		t.Fatalf("valid %+v", v)
	}
	r = e.do("POST", "/api/v1/workflows/validate", map[string]any{"name": "x", "steps": []any{map[string]any{"id": "a", "type": "wait"}}})
	r.json(t, &v)
	if v.Valid || len(v.Errors) == 0 {
		t.Fatalf("invalid %+v", v)
	}
	e.expect(e.do("POST", "/api/v1/workflows/validate", nil), http.StatusBadRequest)

	r = e.do("POST", "/api/v1/workflows/wf-a/validate", nil)
	r.json(t, &v)
	if !v.Valid {
		t.Fatal("stored should be valid")
	}
	r = e.do("POST", "/api/v1/workflows/wf-a/validate", map[string]any{"definition": map[string]any{"name": "x", "steps": []any{}}})
	r.json(t, &v)
	if v.Valid {
		t.Fatal("empty steps should be invalid")
	}
	e.expect(e.do("POST", "/api/v1/workflows/nope/validate", nil), http.StatusNotFound)

	r = e.do("GET", "/api/v1/workflows/schema", nil)
	e.expect(r, http.StatusOK)
	if r.Header().Get("Content-Type") != "application/schema+json" || !strings.Contains(r.Body.String(), "$schema") {
		t.Fatalf("schema %s", r.Header())
	}
	r = e.do("GET", "/api/v1/workflow-nodes", nil)
	var nodes struct{ Items []workflow.NodeSpec }
	r.json(t, &nodes)
	if len(nodes.Items) < 10 {
		t.Fatalf("catalog %d", len(nodes.Items))
	}
}

func TestWorkflowRunAndRuns(t *testing.T) {
	e := newEnv(t)
	e.createWorkflow(simpleWorkflow("wf-a"))
	e.createWorkflow(slowWorkflow("wf-slow"))

	// Secret literal rejected; {secret_id} accepted.
	lit := e.do("POST", "/api/v1/workflows/wf-a/run", map[string]any{"inputs": map[string]any{"host": "192.0.2.1", "pw": "hunter2"}})
	e.expect(lit, http.StatusBadRequest)
	if !strings.Contains(lit.Body.String(), "secret_literal") {
		t.Fatalf("secret literal %s", lit.Body.String())
	}
	e.expect(e.do("POST", "/api/v1/workflows/wf-a/run", map[string]any{"inputs": map[string]any{"host": "192.0.2.1", "pw": map[string]any{"secret_id": "x", "extra": 1}}}), http.StatusBadRequest)
	e.expect(e.do("POST", "/api/v1/workflows/wf-a/run", map[string]any{"inputs": map[string]any{}}), http.StatusBadRequest) // host required
	r := e.do("POST", "/api/v1/workflows/wf-a/run", map[string]any{"inputs": map[string]any{"host": "192.0.2.1", "pw": map[string]any{"secret_id": "vault:lab"}}})
	e.expect(r, http.StatusAccepted)
	var acc RunAccepted
	r.json(t, &acc)
	if acc.RunID == "" || acc.WorkflowID != "wf-a" || r.Header().Get("Location") != "/api/v1/runs/"+acc.RunID {
		t.Fatalf("accepted %+v", acc)
	}
	run := e.waitRun(acc.RunID)
	if run.Status != workflow.RunSucceeded || run.Inputs["pw"] != "vault:lab" || run.Trigger.Type != "rest" || run.Trigger.Principal.Source != contracts.SourceREST {
		t.Fatalf("run %+v", run)
	}

	// Dry run via header and via body; dry-run endpoint.
	for _, req := range []resp{
		e.do("POST", "/api/v1/workflows/wf-a/run", map[string]any{"inputs": map[string]any{"host": "192.0.2.1"}}, HeaderDryRun, "1"),
		e.do("POST", "/api/v1/workflows/wf-a/run", map[string]any{"inputs": map[string]any{"host": "192.0.2.1"}, "dry_run": true}),
		e.do("POST", "/api/v1/workflows/wf-a/dry-run", map[string]any{"inputs": map[string]any{"host": "192.0.2.1"}}),
		e.do("POST", "/api/v1/workflows/wf-a/dry-run", nil),
	} {
		e.expect(req, http.StatusOK)
		if m := req.m(t); m["dry_run"] != true || m["impact"] == nil {
			t.Fatalf("dry run %v", m)
		}
	}
	// Dry runs accept bare secret references (nothing is resolved) but not malformed objects.
	e.expect(e.do("POST", "/api/v1/workflows/wf-a/dry-run", map[string]any{"inputs": map[string]any{"pw": "vault:lab"}}), http.StatusOK)
	e.expect(e.do("POST", "/api/v1/workflows/wf-a/dry-run", map[string]any{"inputs": map[string]any{"pw": map[string]any{"x": 1}}}), http.StatusBadRequest)
	e.expect(e.do("POST", "/api/v1/workflows/wf-a/dry-run", "{"), http.StatusBadRequest)
	e.expect(e.do("POST", "/api/v1/workflows/nope/dry-run", nil), http.StatusNotFound)
	e.expect(e.do("POST", "/api/v1/workflows/wf-a/run", "{"), http.StatusBadRequest)

	// Disabled workflow cannot run.
	e.expect(e.do("PATCH", "/api/v1/workflows/wf-a", map[string]any{"enabled": false}), http.StatusOK)
	dis := e.do("POST", "/api/v1/workflows/wf-a/run", map[string]any{"inputs": map[string]any{"host": "192.0.2.1"}})
	e.expect(dis, http.StatusConflict)

	// Slow run: list, filter, cancel.
	r = e.do("POST", "/api/v1/workflows/wf-slow/run", nil, "X-CSD-Client", "web")
	e.expect(r, http.StatusAccepted)
	r.json(t, &acc)
	slowID := acc.RunID
	e.waitStep(slowID, "w", workflow.StepRunning)

	var page contracts.Page[RunSummary]
	e.do("GET", "/api/v1/runs", nil).json(t, &page)
	if len(page.Items) != 2 || page.Items[0].ID != slowID {
		t.Fatalf("runs newest first %+v", page.Items)
	}
	e.do("GET", "/api/v1/runs?limit=1", nil).json(t, &page)
	if len(page.Items) != 1 || page.NextCursor == "" {
		t.Fatalf("page %+v", page)
	}
	cur := page.NextCursor
	page = contracts.Page[RunSummary]{}
	e.do("GET", "/api/v1/runs?limit=1&cursor="+cur, nil).json(t, &page)
	if len(page.Items) != 1 || page.Items[0].ID == slowID || page.NextCursor != "" {
		t.Fatalf("page2 %+v", page)
	}
	e.do("GET", "/api/v1/runs?state=running,queued", nil).json(t, &page)
	if len(page.Items) != 1 || page.Items[0].ID != slowID || page.Items[0].StepCounts[workflow.StepRunning] != 1 {
		t.Fatalf("state filter %+v", page.Items)
	}
	e.do("GET", "/api/v1/runs?state=succeeded&workflow_id=wf-a", nil).json(t, &page)
	if len(page.Items) != 1 || page.Items[0].WorkflowID != "wf-a" {
		t.Fatalf("succeeded filter %+v", page.Items)
	}
	e.expect(e.do("GET", "/api/v1/runs?state=bogus", nil), http.StatusBadRequest)
	e.expect(e.do("GET", "/api/v1/runs?nope=1", nil), http.StatusBadRequest)
	e.expect(e.do("GET", "/api/v1/runs?limit=x", nil), http.StatusBadRequest)

	r = e.do("GET", "/api/v1/runs/"+slowID, nil)
	e.expect(r, http.StatusOK)
	if r.m(t)["status"] != "running" {
		t.Fatalf("get run %s", r.Body.String())
	}
	e.expect(e.do("GET", "/api/v1/runs/nope", nil), http.StatusNotFound)
	e.expect(e.do("POST", "/api/v1/runs/"+slowID+"/cancel", nil), http.StatusAccepted)
	if got := e.waitRun(slowID); got.Status != workflow.RunCancelled || got.Trigger.Type != "rest" {
		t.Fatalf("cancelled %+v", got)
	}
	e.expect(e.do("POST", "/api/v1/runs/"+slowID+"/cancel", nil), http.StatusConflict)
	e.expect(e.do("POST", "/api/v1/runs/nope/cancel", nil), http.StatusNotFound)
}

func TestTriggerKind(t *testing.T) {
	for src, want := range map[contracts.Source]string{contracts.SourceWeb: "manual", contracts.SourceMCP: "mcp", contracts.SourceREST: "rest"} {
		if got := triggerKind(contracts.Principal{Source: src}); got != want {
			t.Errorf("%s: %s", src, got)
		}
	}
}

func TestEngineClosedIsUnavailable(t *testing.T) {
	e := newEnv(t)
	e.createWorkflow(slowWorkflow("wf-slow"))
	e.engine.Close()
	r := e.do("POST", "/api/v1/workflows/wf-slow/run", nil)
	e.expect(r, http.StatusServiceUnavailable)
}

func TestMacroCRUDAndRun(t *testing.T) {
	e := newEnv(t)
	r := e.do("POST", "/api/v1/macros", simpleMacro("mc-a"))
	e.expect(r, http.StatusCreated)
	if r.m(t)["enabled"] != true {
		t.Fatal("default enabled")
	}
	gen := simpleMacro("")
	delete(gen, "id")
	r = e.do("POST", "/api/v1/macros", gen)
	e.expect(r, http.StatusCreated)
	if !strings.HasPrefix(r.m(t)["id"].(string), "mc-") {
		t.Fatal("generated macro id")
	}
	e.expect(e.do("POST", "/api/v1/macros", simpleMacro("mc-a")), http.StatusConflict)
	e.expect(e.do("POST", "/api/v1/macros", simpleMacro("1bad")), http.StatusBadRequest)
	e.expect(e.do("POST", "/api/v1/macros", map[string]any{"id": "mc-e", "name": "e", "steps": []any{}}), http.StatusBadRequest)
	e.expect(e.do("POST", "/api/v1/macros", "{"), http.StatusBadRequest)

	var page contracts.Page[MacroSummary]
	e.do("GET", "/api/v1/macros?vendor=fortinet&q=show", nil).json(t, &page)
	if len(page.Items) != 2 {
		t.Fatalf("list %+v", page)
	}
	e.do("GET", "/api/v1/macros?vendor=cisco", nil).json(t, &page)
	if len(page.Items) != 0 {
		t.Fatal("vendor filter")
	}
	e.do("GET", "/api/v1/macros?q=zzz", nil).json(t, &page)
	if len(page.Items) != 0 {
		t.Fatal("q filter")
	}
	e.expect(e.do("GET", "/api/v1/macros?x=1", nil), http.StatusBadRequest)
	e.expect(e.do("GET", "/api/v1/macros?cursor=!!", nil), http.StatusBadRequest)

	var view map[string]any
	e.do("GET", "/api/v1/macros/mc-a", nil).json(t, &view)
	view["description"] = "new"
	r = e.do("PUT", "/api/v1/macros/mc-a", view)
	e.expect(r, http.StatusOK)
	view["id"] = "zzz"
	e.expect(e.do("PUT", "/api/v1/macros/mc-a", view), http.StatusBadRequest)
	e.expect(e.do("PUT", "/api/v1/macros/mc-a", "{"), http.StatusBadRequest)
	e.expect(e.do("PUT", "/api/v1/macros/nope", view), http.StatusNotFound)
	r = e.do("PATCH", "/api/v1/macros/mc-a", map[string]any{"vars": map[string]any{"cmd": "get system performance status"}})
	e.expect(r, http.StatusOK)
	if r.m(t)["description"] != "new" {
		t.Fatal("patch keeps fields")
	}
	e.expect(e.do("PATCH", "/api/v1/macros/mc-a", "1"), http.StatusBadRequest)
	e.expect(e.do("PATCH", "/api/v1/macros/mc-a", map[string]any{"nope": 1}), http.StatusBadRequest)
	e.expect(e.do("GET", "/api/v1/macros/name:Show%20mc-a", nil), http.StatusOK)
	e.expect(e.do("GET", "/api/v1/macros/nope", nil), http.StatusNotFound)

	// Dry run lists commands with risk; nothing is sent.
	r = e.do("POST", "/api/v1/macros/mc-a/run", map[string]any{"session_id": "s1", "vars": map[string]any{"cmd": "execute factory-reset"}, "dry_run": true})
	e.expect(r, http.StatusOK)
	var dry struct {
		DryRun bool        `json:"dry_run"`
		Impact MacroImpact `json:"impact"`
	}
	r.json(t, &dry)
	if !dry.DryRun || len(dry.Impact.Commands) != 1 || dry.Impact.Commands[0].Text != "execute factory-reset" || !dry.Impact.Blocked || !dry.Impact.Destructive {
		t.Fatalf("dry %+v", dry)
	}
	if len(e.broker.Sent()) != 0 {
		t.Fatal("dry run sent data")
	}
	e.expect(e.do("POST", "/api/v1/macros/mc-a/run", map[string]any{"session_id": "s1"}, HeaderDryRun, "1"), http.StatusOK)

	// Real run.
	e.broker.On("s1", macrotest.Rule{Match: "performance", Reply: []string{"CPU 3%\r\nFGT # "}})
	e.broker.On("s2", macrotest.Rule{Match: "performance", Reply: []string{"no prompt\r\n"}})
	e.expect(e.do("POST", "/api/v1/macros/mc-a/run", map[string]any{}), http.StatusBadRequest)
	ids := make([]string, MaxMacroTargets+1)
	for i := range ids {
		ids[i] = "s" + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	e.expect(e.do("POST", "/api/v1/macros/mc-a/run", map[string]any{"session_ids": ids}), http.StatusBadRequest)
	e.expect(e.do("POST", "/api/v1/macros/mc-a/run", nil), http.StatusBadRequest)
	e.expect(e.do("POST", "/api/v1/macros/nope/run", map[string]any{"session_id": "s1"}), http.StatusNotFound)

	// Synchronous single-target run returns macro.Result (+ run_id).
	r = e.do("POST", "/api/v1/macros/mc-a/run", map[string]any{"session_id": "s1", "inputs": map[string]any{"x": 1}})
	e.expect(r, http.StatusOK)
	var single struct {
		macro.Result
		RunID string `json:"run_id"`
	}
	r.json(t, &single)
	if single.Status != macro.StatusSucceeded || single.SessionID != "s1" || len(single.Transcript) == 0 || !strings.HasPrefix(single.RunID, macroRunPrefix) {
		t.Fatalf("sync result %s", r.Body.String())
	}
	run := waitMacro(t, e.h, single.RunID)
	if run.State != MacroRunSucceeded || len(run.Results) != 1 || run.Principal.Name != "tester" {
		t.Fatalf("macro run %+v", run)
	}
	sent := e.broker.Sent()
	if len(sent) != 1 || sent[0].Principal.Source != contracts.SourceMacro {
		t.Fatalf("sent %+v", sent)
	}

	// Multi-session run with one failure → failed.
	r = e.do("POST", "/api/v1/macros/mc-a/run", map[string]any{"session_id": "s1", "session_ids": []string{"s2", "s1", " "}})
	e.expect(r, http.StatusOK)
	var group macroGroupResult
	r.json(t, &group)
	if group.Status != MacroRunFailed || len(group.Results) != 2 || len(group.Transcript) < 3 || group.Transcript[0].Kind != macro.EntryInfo {
		t.Fatalf("group result %s", r.Body.String())
	}
	run = waitMacro(t, e.h, group.RunID)
	if run.State != MacroRunFailed || len(run.Results) != 2 || run.Error == "" {
		t.Fatalf("multi %+v", run)
	}

	var runs contracts.Page[MacroRun]
	e.do("GET", "/api/v1/macro-runs?macro_id=mc-a&state=failed", nil).json(t, &runs)
	if len(runs.Items) != 1 || runs.Items[0].ID != run.ID {
		t.Fatalf("macro runs %+v", runs)
	}
	e.do("GET", "/api/v1/macro-runs?limit=1", nil).json(t, &runs)
	if len(runs.Items) != 1 || runs.NextCursor == "" {
		t.Fatalf("macro runs page %+v", runs)
	}
	e.expect(e.do("GET", "/api/v1/macro-runs?bad=1", nil), http.StatusBadRequest)
	e.expect(e.do("GET", "/api/v1/macro-runs?limit=-1", nil), http.StatusBadRequest)
	e.expect(e.do("GET", "/api/v1/macro-runs/"+run.ID, nil), http.StatusOK)
	e.expect(e.do("GET", "/api/v1/macro-runs/mr-nope", nil), http.StatusNotFound)
	e.expect(e.do("POST", "/api/v1/macro-runs/"+run.ID+"/cancel", nil), http.StatusConflict)
	e.expect(e.do("POST", "/api/v1/macro-runs/mr-nope/cancel", nil), http.StatusNotFound)

	// Cancel a run that waits for a prompt that never comes.
	e.expect(e.do("PATCH", "/api/v1/macros/mc-a", map[string]any{"steps": []any{
		map[string]any{"op": "send", "text": "x"}, map[string]any{"op": "wait_for", "pattern": "never", "timeout": "1m"}}}), http.StatusOK)
	r = e.do("POST", "/api/v1/macros/mc-a/run", map[string]any{"session_id": "s3", "async": true})
	e.expect(r, http.StatusAccepted)
	id := r.m(t)["run_id"].(string)
	waitSent(t, e.broker, "s3")
	e.expect(e.do("POST", "/api/v1/macro-runs/"+id+"/cancel", nil), http.StatusAccepted)
	if run = waitMacro(t, e.h, id); run.State != MacroRunCancelled {
		t.Fatalf("cancel %+v", run)
	}

	// Disabled macro cannot run.
	e.expect(e.do("PATCH", "/api/v1/macros/mc-a", map[string]any{"enabled": false}), http.StatusOK)
	e.expect(e.do("POST", "/api/v1/macros/mc-a/run", map[string]any{"session_id": "s1"}), http.StatusConflict)

	e.expect(e.do("DELETE", "/api/v1/macros/mc-a", nil), http.StatusNoContent)
	e.expect(e.do("DELETE", "/api/v1/macros/mc-a", nil), http.StatusNotFound)
}

func waitMacro(t *testing.T, h *Handler, id string) MacroRun {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	run, ok := h.macros.wait(ctx, id)
	if !ok || run.State == MacroRunRunning {
		t.Fatalf("macro run %s not finished: %+v", id, run)
	}
	return run
}

func waitSent(t *testing.T, b *macrotest.Broker, sid string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(b.SentData(sid)) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("nothing sent")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestMacroRunLimits(t *testing.T) {
	e := newEnv(t)
	tr := newMacroRuns(1, 2, e.h.clk)
	m := &macro.Macro{ID: "m", Name: "m", Steps: []macro.Step{{Op: macro.OpWaitFor, Pattern: "never", Timeout: contracts.Duration(time.Minute)}}}
	rn := &macro.Runner{Broker: e.broker, Logger: quiet}
	first, err := tr.start(rn, m, []macro.Target{{SessionID: "s1"}}, macro.Options{}, contracts.Principal{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.start(rn, m, []macro.Target{{SessionID: "s2"}}, macro.Options{}, contracts.Principal{}); !hasCode(err, contracts.ErrResourceLimit) {
		t.Fatalf("concurrency limit: %v", err)
	}
	if err := tr.cancel(first.ID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tr.wait(ctx, first.ID)
	// Retention: only the newest finished runs are kept.
	quick := &macro.Macro{ID: "q", Name: "q", Steps: []macro.Step{{Op: macro.OpSetVar, Var: "a", Value: "1"}}}
	var last MacroRun
	for range 3 {
		var err error
		for {
			last, err = tr.start(rn, quick, []macro.Target{{SessionID: "s"}}, macro.Options{}, contracts.Principal{})
			if err == nil {
				break
			}
			time.Sleep(time.Millisecond) // previous run still releasing its slot
		}
		tr.wait(ctx, last.ID)
	}
	if l := tr.list(); len(l) != 2 || l[0].ID != last.ID {
		t.Fatalf("retention %d", len(l))
	}
	if _, ok := tr.get(first.ID); ok {
		t.Fatal("oldest run not evicted")
	}
	if _, ok := tr.wait(ctx, "missing"); ok {
		t.Fatal("wait on missing")
	}
	tr.close()
	if _, err := tr.start(rn, quick, nil, macro.Options{}, contracts.Principal{}); !hasCode(err, contracts.ErrUnavailable) {
		t.Fatalf("after close: %v", err)
	}
}

func TestTrimResult(t *testing.T) {
	if trimResult(nil) != nil {
		t.Fatal("nil")
	}
	small := &macro.Result{Transcript: []macro.Entry{{Text: "a"}}}
	if got := trimResult(small); got.Truncated || len(got.Transcript) != 1 {
		t.Fatal("small trimmed")
	}
	big := &macro.Result{}
	for range 10 {
		big.Transcript = append(big.Transcript, macro.Entry{Text: strings.Repeat("x", maxMacroResultText/4)})
	}
	got := trimResult(big)
	if !got.Truncated || len(got.Transcript) != 4 || len(big.Transcript) != 10 {
		t.Fatalf("trim %d", len(got.Transcript))
	}
}

func TestScheduleRoutes(t *testing.T) {
	e := newEnv(t)
	e.createWorkflow(simpleWorkflow("wf-a"))
	spec := map[string]any{"name": "nightly", "workflow_id": "name:Simple wf-a", "kind": "cron", "cron": "0 2 * * *",
		"timezone": "Europe/Stockholm", "inputs": map[string]any{"host": "192.0.2.20", "pw": map[string]any{"secret_id": "vault:lab"}}}
	r := e.do("POST", "/api/v1/schedules", spec)
	e.expect(r, http.StatusCreated)
	sc := r.m(t)
	id := sc["id"].(string)
	if sc["enabled"] != true || sc["workflow_id"] != "wf-a" || sc["next_run"] == nil {
		t.Fatalf("created %v", sc)
	}
	// Errors.
	for _, bad := range []map[string]any{
		{"name": "x", "kind": "cron", "cron": "0 2 * * *"},                                  // no workflow
		{"name": "x", "workflow_id": "nope", "kind": "cron", "cron": "0 2 * * *"},           // unknown workflow
		{"name": "x", "workflow_id": "wf-a", "kind": "cron", "cron": "bad"},                 // bad cron (inputs missing too)
		{"name": "x", "workflow_id": "wf-a", "kind": "interval", "every": "1h"},             // missing required input
		{"name": "x", "workflow_id": "wf-a", "kind": "interval", "every": "1h", "bogus": 1}, // unknown field
		{"name": "x", "workflow_id": "wf-a", "kind": "interval", "every": "1h", "inputs": map[string]any{"host": "h", "pw": "literal"}},
		{"name": "x", "workflow_id": "wf-a", "kind": "nope", "inputs": map[string]any{"host": "h"}},
	} {
		e.expect(e.do("POST", "/api/v1/schedules", bad), http.StatusBadRequest)
	}

	e.expect(e.do("GET", "/api/v1/schedules/"+id, nil), http.StatusOK)
	e.expect(e.do("GET", "/api/v1/schedules/name:nightly", nil), http.StatusOK)
	e.expect(e.do("GET", "/api/v1/schedules/name:none", nil), http.StatusNotFound)
	e.expect(e.do("GET", "/api/v1/schedules/nope", nil), http.StatusNotFound)

	var page contracts.Page[map[string]any]
	e.do("GET", "/api/v1/schedules?workflow_id=wf-a&enabled=true", nil).json(t, &page)
	if len(page.Items) != 1 {
		t.Fatalf("list %+v", page)
	}
	e.do("GET", "/api/v1/schedules?enabled=false", nil).json(t, &page)
	if len(page.Items) != 0 {
		t.Fatal("enabled filter")
	}
	e.expect(e.do("GET", "/api/v1/schedules?enabled=maybe", nil), http.StatusBadRequest)
	e.expect(e.do("GET", "/api/v1/schedules?x=1", nil), http.StatusBadRequest)
	e.expect(e.do("GET", "/api/v1/schedules?limit=99999", nil), http.StatusBadRequest)

	// next / preview.
	var up Upcoming
	e.do("GET", "/api/v1/schedules/"+id+"/next?count=3", nil).json(t, &up)
	if len(up.Items) != 3 || !up.Items[1].After(up.Items[0]) {
		t.Fatalf("next %+v", up)
	}
	e.do("GET", "/api/v1/schedules/"+id+"/next", nil).json(t, &up)
	if len(up.Items) != defaultPreviewCount {
		t.Fatal("default count")
	}
	e.expect(e.do("GET", "/api/v1/schedules/"+id+"/next?count=0", nil), http.StatusBadRequest)
	e.expect(e.do("GET", "/api/v1/schedules/"+id+"/next?other=1", nil), http.StatusBadRequest)
	e.expect(e.do("GET", "/api/v1/schedules/nope/next", nil), http.StatusNotFound)
	e.do("POST", "/api/v1/schedules/preview", map[string]any{"kind": "interval", "every": "15m", "count": 4}).json(t, &up)
	if len(up.Items) != 4 || up.Items[1].Sub(up.Items[0]) != 15*time.Minute {
		t.Fatalf("preview %+v", up)
	}
	e.do("POST", "/api/v1/schedules/preview", map[string]any{"kind": "once", "at": "2020-01-01T00:00:00Z"}).json(t, &up)
	if up.Items == nil {
		t.Fatal("preview items must be [] not null")
	}
	e.expect(e.do("POST", "/api/v1/schedules/preview", map[string]any{"kind": "cron", "cron": "x"}), http.StatusBadRequest)
	e.expect(e.do("POST", "/api/v1/schedules/preview", map[string]any{"kind": "cron", "cron": "* * * * *", "count": 1000}), http.StatusBadRequest)
	e.expect(e.do("POST", "/api/v1/schedules/preview", nil), http.StatusBadRequest)

	// PUT round trip, PATCH disable, enable/disable endpoints.
	var view map[string]any
	e.do("GET", "/api/v1/schedules/"+id, nil).json(t, &view)
	view["cron"] = "30 3 * * *"
	r = e.do("PUT", "/api/v1/schedules/"+id, view)
	e.expect(r, http.StatusOK)
	if r.m(t)["cron"] != "30 3 * * *" {
		t.Fatal("put cron")
	}
	view["id"] = "other"
	e.expect(e.do("PUT", "/api/v1/schedules/"+id, view), http.StatusBadRequest)
	e.expect(e.do("PUT", "/api/v1/schedules/"+id, "{"), http.StatusBadRequest)
	e.expect(e.do("PUT", "/api/v1/schedules/nope", view), http.StatusNotFound)
	r = e.do("PATCH", "/api/v1/schedules/"+id, map[string]any{"enabled": false})
	e.expect(r, http.StatusOK)
	if r.m(t)["enabled"] != false {
		t.Fatal("patch disable")
	}
	e.expect(e.do("PATCH", "/api/v1/schedules/"+id, map[string]any{"cron": "bad"}), http.StatusBadRequest)
	e.expect(e.do("PATCH", "/api/v1/schedules/"+id, map[string]any{"zzz": 1}), http.StatusBadRequest)
	e.expect(e.do("PATCH", "/api/v1/schedules/"+id, "true"), http.StatusBadRequest)
	r = e.do("POST", "/api/v1/schedules/"+id+"/enable", nil)
	e.expect(r, http.StatusOK)
	if r.m(t)["enabled"] != true {
		t.Fatal("enable")
	}
	r = e.do("POST", "/api/v1/schedules/"+id+"/disable", nil)
	if r.m(t)["enabled"] != false {
		t.Fatal("disable")
	}
	e.expect(e.do("POST", "/api/v1/schedules/nope/enable", nil), http.StatusNotFound)

	// Persisted in the DB store.
	stored, err := e.stores.Schedules.ListSchedules(context.Background())
	if err != nil || len(stored) != 1 || stored[0].Enabled {
		t.Fatalf("stored %+v %v", stored, err)
	}
	e.expect(e.do("DELETE", "/api/v1/schedules/"+id, nil), http.StatusNoContent)
	e.expect(e.do("DELETE", "/api/v1/schedules/"+id, nil), http.StatusNotFound)
}

func TestScheduleTrigger(t *testing.T) {
	e := newEnv(t)
	e.createWorkflow(simpleWorkflow("wf-a"))
	tr := NewScheduleTrigger(e.engine, e.stores.Workflows)
	ctx := context.Background()
	id, err := tr.TriggerWorkflow(ctx, scheduleReq("wf-a", map[string]any{"host": "192.0.2.5", "pw": map[string]any{"secret_id": "vault:x"}}))
	if err != nil {
		t.Fatal(err)
	}
	run := e.waitRun(id)
	if run.Status != workflow.RunSucceeded || run.Trigger.Type != "schedule" || run.Trigger.ScheduleID != "sc-1" || run.Trigger.Principal.Source != contracts.SourceSystem {
		t.Fatalf("scheduled run %+v", run)
	}
	if _, err := tr.TriggerWorkflow(ctx, scheduleReq("nope", nil)); err == nil {
		t.Fatal("unknown workflow")
	}
	if _, err := tr.TriggerWorkflow(ctx, scheduleReq("wf-a", map[string]any{"host": "h", "pw": "literal"})); !hasCode(err, contracts.ErrInvalid) {
		t.Fatalf("literal secret: %v", err)
	}
	if _, err := tr.TriggerWorkflow(ctx, scheduleReq("wf-a", nil)); err == nil {
		t.Fatal("missing input accepted")
	}
	e.expect(e.do("PATCH", "/api/v1/workflows/wf-a", map[string]any{"enabled": false}), http.StatusOK)
	if _, err := tr.TriggerWorkflow(ctx, scheduleReq("wf-a", map[string]any{"host": "h"})); !hasCode(err, contracts.ErrConflict) {
		t.Fatalf("disabled: %v", err)
	}
}

func TestAuthzEveryRoute(t *testing.T) {
	e := newEnv(t)
	e.authz.denyAll = true
	routes := []struct{ method, path, action string }{
		{"GET", "/api/v1/workflows", "workflow.list"},
		{"POST", "/api/v1/workflows", "workflow.create"},
		{"POST", "/api/v1/workflows/validate", "workflow.validate"},
		{"GET", "/api/v1/workflows/schema", "workflow.schema"},
		{"GET", "/api/v1/workflows/x", "workflow.get"},
		{"PUT", "/api/v1/workflows/x", "workflow.update"},
		{"PATCH", "/api/v1/workflows/x", "workflow.update"},
		{"DELETE", "/api/v1/workflows/x", "workflow.delete"},
		{"POST", "/api/v1/workflows/x/validate", "workflow.validate"},
		{"POST", "/api/v1/workflows/x/dry-run", "workflow.dry_run"},
		{"POST", "/api/v1/workflows/x/run", "workflow.run"},
		{"GET", "/api/v1/workflow-nodes", "workflow.nodes"},
		{"GET", "/api/v1/runs", "run.list"},
		{"GET", "/api/v1/runs/x", "run.get"},
		{"POST", "/api/v1/runs/x/cancel", "run.cancel"},
		{"GET", "/api/v1/macros", "macro.list"},
		{"POST", "/api/v1/macros", "macro.create"},
		{"GET", "/api/v1/macros/x", "macro.get"},
		{"PUT", "/api/v1/macros/x", "macro.update"},
		{"PATCH", "/api/v1/macros/x", "macro.update"},
		{"DELETE", "/api/v1/macros/x", "macro.delete"},
		{"POST", "/api/v1/macros/x/run", "macro.run"},
		{"GET", "/api/v1/macro-runs", "macro.list_runs"},
		{"GET", "/api/v1/macro-runs/x", "macro.get_run"},
		{"POST", "/api/v1/macro-runs/x/cancel", "macro.cancel_run"},
		{"GET", "/api/v1/schedules", "schedule.list"},
		{"POST", "/api/v1/schedules", "schedule.create"},
		{"POST", "/api/v1/schedules/preview", "schedule.preview"},
		{"GET", "/api/v1/schedules/x", "schedule.get"},
		{"PUT", "/api/v1/schedules/x", "schedule.update"},
		{"PATCH", "/api/v1/schedules/x", "schedule.update"},
		{"DELETE", "/api/v1/schedules/x", "schedule.delete"},
		{"POST", "/api/v1/schedules/x/enable", "schedule.enable"},
		{"POST", "/api/v1/schedules/x/disable", "schedule.disable"},
		{"GET", "/api/v1/schedules/x/next", "schedule.next"},
	}
	for _, rt := range routes {
		r := e.do(rt.method, rt.path, "{}")
		if r.Code != http.StatusForbidden || !e.authz.has(rt.action) {
			t.Errorf("%s %s: status %d, action %s recorded=%v", rt.method, rt.path, r.Code, rt.action, e.authz.has(rt.action))
		}
	}
}

func TestHelpers(t *testing.T) {
	if _, err := mergePatch([]byte("{"), []byte("{}")); err == nil {
		t.Fatal("bad doc")
	}
	if _, err := mergePatch([]byte("{}"), []byte("{")); err == nil {
		t.Fatal("bad patch")
	}
	out, _ := mergePatch([]byte(`{"a":1,"b":{"c":2}}`), []byte(`{"b":{"d":3},"a":null,"e":[1]}`))
	if string(out) != `{"b":{"c":2,"d":3},"e":[1]}` {
		t.Fatalf("merge %s", out)
	}
	out, _ = mergePatch([]byte(`{"a":1}`), []byte(`{"a":{"x":1}}`))
	if string(out) != `{"a":{"x":1}}` {
		t.Fatalf("merge into scalar %s", out)
	}
	if waitMS(-5) != 0 || waitMS(999999) != 60*time.Second || waitMS(10) != 10*time.Millisecond {
		t.Fatal("waitMS")
	}
	if apiErr(workflow.ErrClosed).(*contracts.Error).Code != contracts.ErrUnavailable {
		t.Fatal("closed mapping")
	}
	if ce := apiErr(&macro.ValidationError{Problems: []string{"p"}}).(*contracts.Error); ce.Code != contracts.ErrInvalid {
		t.Fatal("macro validation mapping")
	}
	v := validationOf(&workflow.Definition{})
	if v.Valid || len(v.Errors) == 0 {
		t.Fatal("empty def valid")
	}
}

func scheduleReq(wf string, in map[string]any) scheduleTriggerReq {
	return scheduleTriggerReq{ScheduleID: "sc-1", WorkflowID: wf, Inputs: in}
}

type scheduleTriggerReq = schedule.TriggerRequest
