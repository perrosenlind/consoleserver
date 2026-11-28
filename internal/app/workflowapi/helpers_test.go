package workflowapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/macro"
	"github.com/perrosenlind/consoleserver/internal/app/macro/macrotest"
	"github.com/perrosenlind/consoleserver/internal/app/schedule"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func openDB(t *testing.T, path string) *db.DB {
	t.Helper()
	if path == "" {
		path = filepath.Join(t.TempDir(), "t.db")
	}
	d, err := db.Open(context.Background(), db.Options{DSN: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

type fakeRisk struct{}

func (fakeRisk) Evaluate(cmd, vendor, dev string) []workflow.RiskMatch {
	switch {
	case strings.Contains(cmd, "factory-reset"):
		return []workflow.RiskMatch{{RuleID: "r1", Name: "factory reset", Action: contracts.RiskBlock}}
	case strings.Contains(cmd, "reboot"):
		return []workflow.RiskMatch{{RuleID: "r2", Name: "reboot", Action: contracts.RiskApproval}}
	}
	return nil
}

// recAuthz records actions and denies those in deny.
type recAuthz struct {
	mu      sync.Mutex
	actions []string
	deny    map[string]bool
	denyAll bool
}

func (a *recAuthz) Allow(p contracts.Principal, action, resource string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.actions = append(a.actions, action)
	if a.denyAll || a.deny[action] {
		return contracts.Errf(contracts.ErrForbidden, "denied "+action)
	}
	return nil
}

func (a *recAuthz) has(action string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, x := range a.actions {
		if x == action {
			return true
		}
	}
	return false
}

type env struct {
	t      *testing.T
	db     *db.DB
	stores *Stores
	broker *macrotest.Broker
	engine *workflow.Engine
	sched  *schedule.Scheduler
	h      *Handler
	mux    *http.ServeMux
	authz  *recAuthz
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, authz: &recAuthz{deny: map[string]bool{}}}
	e.db = openDB(t, "")
	st, err := NewStores(e.db, StoreOptions{FlushInterval: 20 * time.Millisecond, Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	e.stores = st
	t.Cleanup(func() {
		if err := st.Close(context.Background()); err != nil {
			t.Errorf("stores close: %v", err)
		}
	})
	e.broker = macrotest.New()
	e.engine = workflow.New(workflow.Config{Broker: e.broker, Store: st.Runs, Definitions: st.Workflows,
		Macros: st.Macros, Risk: fakeRisk{}, Logger: quiet})
	t.Cleanup(e.engine.Close)
	e.sched = schedule.New(schedule.Config{Store: st.Schedules, Trigger: NewScheduleTrigger(e.engine, st.Workflows), Logger: quiet})
	if err := e.sched.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	h, err := New(Deps{Engine: e.engine, Workflows: st.Workflows, Macros: st.Macros, MacroRunner: &macro.Runner{Broker: e.broker, Logger: quiet},
		Scheduler: e.sched, Authz: e.authz, Logger: quiet, Risk: fakeRisk{},
		SessionVendor: func(ctx context.Context, id string) string { return "" }})
	if err != nil {
		t.Fatal(err)
	}
	e.h = h
	t.Cleanup(h.Close)
	e.mux = http.NewServeMux()
	h.Register(e.mux)
	return e
}

type resp struct {
	*httptest.ResponseRecorder
}

func (r resp) json(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.Body.Bytes(), v); err != nil {
		t.Fatalf("decode %q: %v", r.Body.String(), err)
	}
}

func (r resp) m(t *testing.T) map[string]any {
	var m map[string]any
	r.json(t, &m)
	return m
}

func (r resp) code(t *testing.T) string {
	t.Helper()
	var b struct {
		Error contracts.Error `json:"error"`
	}
	r.json(t, &b)
	return string(b.Error.Code)
}

func (e *env) do(method, path string, body any, hdr ...string) resp {
	e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		buf, err := json.Marshal(b)
		if err != nil {
			e.t.Fatal(err)
		}
		rd = bytes.NewReader(buf)
	}
	req := httptest.NewRequest(method, path, rd)
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	req = req.WithContext(authz.WithPrincipal(req.Context(), contracts.Principal{Name: "tester", Source: contracts.SourceREST, ClientID: "c-1"}))
	w := httptest.NewRecorder()
	e.mux.ServeHTTP(w, req)
	return resp{w}
}

func (e *env) expect(r resp, status int) {
	e.t.Helper()
	if r.Code != status {
		e.t.Fatalf("status %d (want %d): %s", r.Code, status, r.Body.String())
	}
}

// simpleWorkflow is a dependency-free definition.
func simpleWorkflow(id string) map[string]any {
	return map[string]any{
		"id": id, "name": "Simple " + id, "description": "test workflow",
		"inputs": []any{
			map[string]any{"name": "host", "type": "text", "required": true},
			map[string]any{"name": "pw", "type": "secret"},
		},
		"steps": []any{map[string]any{"id": "set", "type": "set_variable", "params": map[string]any{"name": "greeting", "value": "hi"}}},
	}
}

// slowWorkflow waits an hour (for cancel/restart tests).
func slowWorkflow(id string) map[string]any {
	return map[string]any{"id": id, "name": "Slow " + id,
		"steps": []any{map[string]any{"id": "w", "type": "wait", "params": map[string]any{"duration": "1h"}}}}
}

func (e *env) createWorkflow(def map[string]any) {
	e.t.Helper()
	e.expect(e.do("POST", "/api/v1/workflows", def), http.StatusCreated)
}

func (e *env) waitRun(id string) *workflow.Run {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := e.engine.Wait(ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

// waitStep polls until a step reaches status.
func (e *env) waitStep(runID, step string, st workflow.StepStatus) {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if r, err := e.engine.Get(context.Background(), runID); err == nil && r.Steps[step] != nil && r.Steps[step].Status == st {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.t.Fatalf("step %s of %s never reached %s", step, runID, st)
}

func simpleMacro(id string) map[string]any {
	return map[string]any{"id": id, "name": "Show " + id, "vendor": "fortinet", "description": "show version",
		"vars": map[string]any{"cmd": "get system status"},
		"steps": []any{
			map[string]any{"op": "send", "text": "${vars.cmd}"},
			map[string]any{"op": "wait_for", "pattern": "# ", "timeout": "2s"},
		}}
}
