package workflowapi

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/macro"
	"github.com/perrosenlind/consoleserver/internal/app/macro/macrotest"
	"github.com/perrosenlind/consoleserver/internal/app/schedule"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/app/workflow/clock"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

var t0 = time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)

func hasCode(err error, code contracts.ErrorCode) bool {
	ce, ok := err.(*contracts.Error)
	return ok && ce.Code == code
}

func newStores(t *testing.T, d *db.DB, o StoreOptions) *Stores {
	t.Helper()
	if o.Logger == nil {
		o.Logger = quiet
	}
	s, err := NewStores(d, o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNewStoresErrors(t *testing.T) {
	if _, err := NewStores(nil, StoreOptions{}); err == nil {
		t.Fatal("nil db accepted")
	}
	d := openDB(t, "")
	_ = d.Close()
	if _, err := NewStores(d, StoreOptions{}); err == nil {
		t.Fatal("closed db accepted")
	}
}

func TestWorkflowStoreCRUD(t *testing.T) {
	ctx := context.Background()
	s := newStores(t, openDB(t, ""), StoreOptions{MaxWorkflows: 2}).Workflows
	def := &workflow.Definition{ID: "wf-a", Name: "A", Steps: []workflow.Step{{ID: "s", Type: "fail"}}}
	rec, err := s.Create(ctx, def, true)
	if err != nil || rec.Definition.ID != "wf-a" || !rec.Enabled || rec.CreatedAt.IsZero() {
		t.Fatalf("create %+v %v", rec, err)
	}
	if _, err := s.Create(ctx, def, true); !hasCode(err, contracts.ErrConflict) {
		t.Fatalf("dup: %v", err)
	}
	if _, err := s.Create(ctx, &workflow.Definition{ID: "01BAD", Name: "x"}, true); !hasCode(err, contracts.ErrInvalid) {
		t.Fatalf("bad id: %v", err)
	}
	if _, err := s.Create(ctx, &workflow.Definition{ID: "wf-b", Name: "B"}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, &workflow.Definition{ID: "wf-c", Name: "C"}, false); !hasCode(err, contracts.ErrResourceLimit) {
		t.Fatalf("limit: %v", err)
	}
	if r, err := s.Get(ctx, "name:B"); err != nil || r.Definition.ID != "wf-b" || r.Enabled {
		t.Fatalf("by name %+v %v", r, err)
	}
	if d, err := s.GetDefinition(ctx, "wf-a"); err != nil || d.Name != "A" {
		t.Fatalf("getdef %v %v", d, err)
	}
	if _, err := s.GetDefinition(ctx, "nope"); !db.IsNotFound(err) {
		t.Fatalf("missing: %v", err)
	}
	def.Name = "A2"
	if r, err := s.Update(ctx, def, false); err != nil || r.Definition.Name != "A2" || r.Enabled {
		t.Fatalf("update %+v %v", r, err)
	}
	if _, err := s.Update(ctx, &workflow.Definition{ID: "nope", Name: "x"}, true); !db.IsNotFound(err) {
		t.Fatalf("update missing: %v", err)
	}
	list, err := s.List(ctx)
	if err != nil || len(list) != 2 || list[0].Definition.ID != "wf-a" {
		t.Fatalf("list %v %v", list, err)
	}
	if err := s.Delete(ctx, "wf-a"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "wf-a"); !db.IsNotFound(err) {
		t.Fatalf("delete twice: %v", err)
	}
}

func TestWorkflowStoreCorruptAndClosed(t *testing.T) {
	ctx := context.Background()
	d := openDB(t, "")
	st := newStores(t, d, StoreOptions{})
	if _, err := d.ExecContext(ctx, "INSERT INTO workflows (id, name, body, enabled, created_at, updated_at) VALUES ('wf-x','x','[1]',1,?,?)",
		db.EncodeTime(t0), db.EncodeTime(t0)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, "INSERT INTO macros (id, name, body, enabled, created_at, updated_at) VALUES ('mc-x','x','[1]',1,?,?)",
		db.EncodeTime(t0), db.EncodeTime(t0)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, "INSERT INTO schedules (id, name, body, enabled, created_at, updated_at) VALUES ('sc-x','x','[1]',1,?,?)",
		db.EncodeTime(t0), db.EncodeTime(t0)); err != nil {
		t.Fatal(err)
	}
	if l, err := st.Workflows.List(ctx); err != nil || len(l) != 0 {
		t.Fatalf("corrupt workflow listed: %v %v", l, err)
	}
	if _, err := st.Workflows.Get(ctx, "wf-x"); err == nil {
		t.Fatal("corrupt workflow decoded")
	}
	if l, err := st.Macros.List(ctx); err != nil || len(l) != 0 {
		t.Fatalf("corrupt macro listed: %v %v", l, err)
	}
	if _, err := st.Macros.GetMacro(ctx, "mc-x"); err == nil {
		t.Fatal("corrupt macro decoded")
	}
	if l, err := st.Schedules.ListSchedules(ctx); err != nil || len(l) != 0 {
		t.Fatalf("corrupt schedule listed: %v %v", l, err)
	}
	_ = d.Close()
	def := &workflow.Definition{ID: "wf-a", Name: "A"}
	if _, err := st.Workflows.Create(ctx, def, true); err == nil {
		t.Fatal("closed create")
	}
	if _, err := st.Workflows.List(ctx); err == nil {
		t.Fatal("closed list")
	}
	if _, err := st.Macros.Create(ctx, &macro.Macro{ID: "mc-a"}, true); err == nil {
		t.Fatal("closed macro create")
	}
	if _, err := st.Macros.List(ctx); err == nil {
		t.Fatal("closed macro list")
	}
	if _, err := st.Schedules.ListSchedules(ctx); err == nil {
		t.Fatal("closed schedule list")
	}
	if err := st.Schedules.DeleteSchedule(ctx, "x"); err == nil {
		t.Fatal("closed schedule delete")
	}
	if err := (docTable{d: d, repo: st.Workflows.t.repo, table: db.TableWorkflows}).insert(ctx, "wf-z", "", []byte("{}"), true, t0); err == nil {
		t.Fatal("closed insert")
	}
}

func TestMacroStoreCRUD(t *testing.T) {
	ctx := context.Background()
	s := newStores(t, openDB(t, ""), StoreOptions{MaxMacros: 1}).Macros
	m := &macro.Macro{ID: "mc-a", Name: "A", Steps: []macro.Step{{Op: macro.OpSend, Text: "x"}}}
	if _, err := s.Create(ctx, m, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, &macro.Macro{ID: "bad id"}, true); !hasCode(err, contracts.ErrInvalid) {
		t.Fatalf("bad id: %v", err)
	}
	if _, err := s.Create(ctx, &macro.Macro{ID: "mc-b"}, true); !hasCode(err, contracts.ErrResourceLimit) {
		t.Fatalf("limit: %v", err)
	}
	if got, err := s.GetMacro(ctx, "name:A"); err != nil || got.ID != "mc-a" {
		t.Fatalf("by name %v %v", got, err)
	}
	if _, err := s.GetMacro(ctx, "nope"); !db.IsNotFound(err) {
		t.Fatalf("missing %v", err)
	}
	m.Description = "d"
	if r, err := s.Update(ctx, m, false); err != nil || r.Macro.Description != "d" || r.Enabled {
		t.Fatalf("update %+v %v", r, err)
	}
	if _, err := s.Update(ctx, &macro.Macro{ID: "nope"}, true); !db.IsNotFound(err) {
		t.Fatalf("update missing %v", err)
	}
	if l, err := s.List(ctx); err != nil || len(l) != 1 {
		t.Fatalf("list %v %v", l, err)
	}
	if err := s.Delete(ctx, "mc-a"); err != nil {
		t.Fatal(err)
	}
}

func TestScheduleStore(t *testing.T) {
	ctx := context.Background()
	s := newStores(t, openDB(t, ""), StoreOptions{}).Schedules
	if err := s.SaveSchedule(ctx, schedule.Schedule{}); !hasCode(err, contracts.ErrInvalid) {
		t.Fatalf("no id: %v", err)
	}
	sc := schedule.Schedule{ID: "s1", WorkflowID: "wf", Kind: schedule.KindInterval, Every: contracts.Duration(time.Minute), Enabled: true, CreatedAt: t0}
	if err := s.SaveSchedule(ctx, sc); err != nil {
		t.Fatal(err)
	}
	sc.Name, sc.RunCount = "nightly", 3
	if err := s.SaveSchedule(ctx, sc); err != nil {
		t.Fatal(err)
	}
	l, err := s.ListSchedules(ctx)
	if err != nil || len(l) != 1 || l[0].Name != "nightly" || l[0].RunCount != 3 || !l[0].CreatedAt.Equal(t0) {
		t.Fatalf("list %+v %v", l, err)
	}
	if err := s.DeleteSchedule(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSchedule(ctx, "s1"); err != nil {
		t.Fatalf("delete missing: %v", err)
	}
}

func testRun(id string, st workflow.RunStatus, created time.Time) *workflow.Run {
	return &workflow.Run{ID: id, WorkflowID: "wf", WorkflowName: "wf", Status: st, CreatedAt: created,
		Steps: map[string]*workflow.StepState{"a": {Status: workflow.StepPending}}}
}

// dbStatus reads the persisted status directly from the table.
func dbStatus(t *testing.T, s *RunStore, id string) workflow.RunStatus {
	t.Helper()
	d, err := s.t.repo.Get(context.Background(), id)
	if err != nil {
		t.Fatalf("db get %s: %v", id, err)
	}
	var r workflow.Run
	if err := json.Unmarshal(d.Body, &r); err != nil {
		t.Fatal(err)
	}
	return r.Status
}

func TestRunStoreCoalescing(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(t0)
	st := newStores(t, openDB(t, ""), StoreOptions{Clock: clk, FlushInterval: 2 * time.Second})
	s := st.Runs
	r := testRun("r1", workflow.RunQueued, t0)
	if err := s.SaveRun(ctx, r); err != nil {
		t.Fatal(err)
	}
	if s.Pending() != 0 || dbStatus(t, s, "r1") != workflow.RunQueued {
		t.Fatal("first save must be written immediately")
	}
	for i := range 5 {
		r.Status = workflow.RunRunning
		r.Steps["a"].Attempt = i + 1
		if err := s.SaveRun(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if s.Pending() != 1 || dbStatus(t, s, "r1") != workflow.RunQueued {
		t.Fatalf("updates must be coalesced: pending=%d", s.Pending())
	}
	got, err := s.GetRun(ctx, "r1")
	if err != nil || got.Status != workflow.RunRunning || got.Steps["a"].Attempt != 5 {
		t.Fatalf("read-through dirty: %+v %v", got, err)
	}
	list, err := s.ListRuns(ctx, workflow.RunFilter{Unfinished: true})
	if err != nil || len(list) != 1 || list[0].Status != workflow.RunRunning {
		t.Fatalf("list merges dirty: %v %v", list, err)
	}
	clk.Advance(time.Second)
	if s.Pending() != 1 {
		t.Fatal("flushed too early")
	}
	clk.Advance(time.Second)
	if s.Pending() != 0 || dbStatus(t, s, "r1") != workflow.RunRunning {
		t.Fatalf("not flushed after interval: pending=%d", s.Pending())
	}
	// A further update re-arms the timer; the terminal state supersedes it.
	r.Steps["a"].Attempt = 6
	_ = s.SaveRun(ctx, r)
	r.Status = workflow.RunSucceeded
	if err := s.SaveRun(ctx, r); err != nil {
		t.Fatal(err)
	}
	if s.Pending() != 0 || dbStatus(t, s, "r1") != workflow.RunSucceeded {
		t.Fatal("terminal state must be written immediately")
	}
	clk.Advance(5 * time.Second)
	if dbStatus(t, s, "r1") != workflow.RunSucceeded {
		t.Fatal("stale flush overwrote terminal state")
	}
	if list, _ := s.ListRuns(ctx, workflow.RunFilter{Unfinished: true}); len(list) != 0 {
		t.Fatalf("finished run listed as unfinished: %v", list)
	}

	// Close flushes pending updates; later saves are written through.
	r2 := testRun("r2", workflow.RunQueued, t0.Add(time.Second))
	_ = s.SaveRun(ctx, r2)
	r2.Status = workflow.RunRunning
	_ = s.SaveRun(ctx, r2)
	if s.Pending() != 1 {
		t.Fatal("expected pending")
	}
	if err := st.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if s.Pending() != 0 || dbStatus(t, s, "r2") != workflow.RunRunning {
		t.Fatal("close did not flush")
	}
	r2.Steps["a"].Attempt = 9
	_ = s.SaveRun(ctx, r2)
	if s.Pending() != 0 {
		t.Fatal("save after close must write through")
	}
	clk.Advance(time.Minute) // no timer must fire after close
}

func TestRunStoreFilterAndOrder(t *testing.T) {
	ctx := context.Background()
	s := newStores(t, openDB(t, ""), StoreOptions{}).Runs
	for i, st := range []workflow.RunStatus{workflow.RunSucceeded, workflow.RunRunning, workflow.RunFailed} {
		r := testRun("r"+string(rune('a'+i)), st, t0.Add(time.Duration(i)*time.Minute))
		if i == 2 {
			r.WorkflowID = "other"
		}
		if err := s.SaveRun(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	all, err := s.ListRuns(ctx, workflow.RunFilter{})
	if err != nil || len(all) != 3 || all[0].ID != "rc" || all[2].ID != "ra" {
		t.Fatalf("order %v %v", all, err)
	}
	wf, _ := s.ListRuns(ctx, workflow.RunFilter{WorkflowID: "wf", Limit: 1})
	if len(wf) != 1 || wf[0].ID != "rb" {
		t.Fatalf("filter+limit %v", wf)
	}
	if _, err := s.GetRun(ctx, "zz"); !hasCode(err, contracts.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := s.GetRun(ctx, "bad id!"); !hasCode(err, contracts.ErrNotFound) {
		t.Fatalf("bad id: %v", err)
	}
	if err := s.SaveRun(ctx, &workflow.Run{ID: "bad id!"}); !hasCode(err, contracts.ErrInvalid) {
		t.Fatalf("save bad id: %v", err)
	}
	if err := s.SaveRun(ctx, nil); !hasCode(err, contracts.ErrInvalid) {
		t.Fatalf("save nil: %v", err)
	}
	// A corrupt row is skipped by List and reported by Get.
	if _, err := s.d.ExecContext(ctx, "INSERT INTO workflow_runs (id, name, body, enabled, created_at, updated_at) VALUES ('rx','wf','{',0,?,?)",
		db.EncodeTime(t0), db.EncodeTime(t0)); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.ListRuns(ctx, workflow.RunFilter{}); len(l) != 3 {
		t.Fatalf("corrupt row listed: %d", len(l))
	}
	if _, err := s.GetRun(ctx, "rx"); err == nil {
		t.Fatal("corrupt row decoded")
	}
}

func TestRunStorePrune(t *testing.T) {
	ctx := context.Background()
	s := newStores(t, openDB(t, ""), StoreOptions{MaxRuns: 3}).Runs
	_ = s.SaveRun(ctx, testRun("active", workflow.RunQueued, t0))
	for i := range 5 {
		r := testRun("f"+string(rune('0'+i)), workflow.RunSucceeded, t0.Add(time.Duration(i+1)*time.Second))
		if err := s.SaveRun(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	all, _ := s.ListRuns(ctx, workflow.RunFilter{})
	ids := []string{}
	for _, r := range all {
		ids = append(ids, r.ID)
	}
	if got := strings.Join(ids, ","); got != "f4,f3,active" {
		t.Fatalf("retained %s", got)
	}
}

func TestRunStoreDirtyOverflowAndTruncation(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(t0)
	s := newStores(t, openDB(t, ""), StoreOptions{Clock: clk, MaxDirtyRuns: 2, MaxRunBytes: 600}).Runs
	for _, id := range []string{"a", "b", "c"} {
		r := testRun(id, workflow.RunQueued, t0)
		_ = s.SaveRun(ctx, r)
		r.Status = workflow.RunRunning
		if err := s.SaveRun(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if s.Pending() != 0 || dbStatus(t, s, "c") != workflow.RunRunning {
		t.Fatalf("overflow must flush synchronously: %d", s.Pending())
	}
	big := testRun("big", workflow.RunSucceeded, t0)
	big.Steps["a"].Outputs = map[string]any{"out": strings.Repeat("x", 2000)}
	if err := s.SaveRun(ctx, big); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetRun(ctx, "big")
	if err != nil || got.Steps["a"].Outputs["truncated"] != true {
		t.Fatalf("truncation %+v %v", got, err)
	}
}

func TestRunStoreFlushErrorKeepsPending(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(t0)
	d := openDB(t, "")
	s := newStores(t, d, StoreOptions{Clock: clk}).Runs
	r := testRun("a", workflow.RunQueued, t0)
	_ = s.SaveRun(ctx, r)
	r.Status = workflow.RunRunning
	_ = s.SaveRun(ctx, r)
	_ = d.Close()
	clk.Advance(DefaultFlushInterval) // flush fails, stays pending and re-arms
	if s.Pending() != 1 || clk.Timers() == 0 {
		t.Fatalf("pending=%d timers=%d", s.Pending(), clk.Timers())
	}
	if err := s.Flush(ctx); err == nil {
		t.Fatal("flush on closed db succeeded")
	}
	r.Status = workflow.RunFailed
	if err := s.SaveRun(ctx, r); err == nil {
		t.Fatal("terminal save on closed db succeeded")
	}
	if _, err := s.ListRuns(ctx, workflow.RunFilter{}); err == nil {
		t.Fatal("list on closed db succeeded")
	}
	if _, err := s.GetRun(ctx, "zz"); err == nil || hasCode(err, contracts.ErrNotFound) {
		t.Fatalf("get on closed db: %v", err)
	}
	s.pruneLocked(ctx) // logs and returns
}

func TestRunStoreRestartReload(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "t.db")
	d := openDB(t, path)
	st := newStores(t, d, StoreOptions{FlushInterval: time.Hour})
	r := testRun("a", workflow.RunQueued, t0)
	_ = st.Runs.SaveRun(ctx, r)
	r.Status = workflow.RunRunning
	_ = st.Runs.SaveRun(ctx, r)
	if err := st.Close(ctx); err != nil {
		t.Fatal(err)
	}
	_ = d.Close()

	d2 := openDB(t, path)
	st2 := newStores(t, d2, StoreOptions{FlushInterval: time.Hour})
	defer st2.Close(ctx)
	l, err := st2.Runs.ListRuns(ctx, workflow.RunFilter{Unfinished: true})
	if err != nil || len(l) != 1 || l[0].Status != workflow.RunRunning {
		t.Fatalf("reload %v %v", l, err)
	}
	r.Steps["a"].Attempt = 2
	_ = st2.Runs.SaveRun(ctx, r)
	if st2.Runs.Pending() != 1 {
		t.Fatal("reloaded active run should be coalesced")
	}
}

// TestEngineResumeAcrossRestart runs a real engine on the DB stores, stops
// it mid-run and resumes on a fresh engine.
func TestEngineResumeAcrossRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "t.db")
	d := openDB(t, path)
	st := newStores(t, d, StoreOptions{FlushInterval: time.Hour})
	def := &workflow.Definition{ID: "wf-slow", Name: "slow", Steps: []workflow.Step{{ID: "w", Type: "wait", Params: map[string]any{"duration": "1h"}}}}
	if _, err := st.Workflows.Create(ctx, def, true); err != nil {
		t.Fatal(err)
	}
	eng := workflow.New(workflow.Config{Broker: macrotest.New(), Store: st.Runs, Definitions: st.Workflows, Macros: st.Macros, Logger: quiet})
	run, err := eng.Start(ctx, def, nil, workflow.Trigger{Type: "rest"})
	if err != nil {
		t.Fatal(err)
	}
	first := waitRunning(t, eng, run.ID, time.Time{})
	eng.Close()
	if err := st.Close(ctx); err != nil {
		t.Fatal(err)
	}
	_ = d.Close()

	d2 := openDB(t, path)
	st2 := newStores(t, d2, StoreOptions{})
	eng2 := workflow.New(workflow.Config{Broker: macrotest.New(), Store: st2.Runs, Definitions: st2.Workflows, Macros: st2.Macros, Logger: quiet})
	t.Cleanup(func() { _ = st2.Close(ctx) })
	t.Cleanup(eng2.Close)
	n, err := eng2.Resume(ctx)
	if err != nil || n != 1 {
		t.Fatalf("resume %d %v", n, err)
	}
	waitRunning(t, eng2, run.ID, first)
	if err := eng2.Cancel(ctx, run.ID); err != nil {
		t.Fatal(err)
	}
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r, err := eng2.Wait(wctx, run.ID)
	if err != nil || r.Status != workflow.RunCancelled || r.Resumed != 1 {
		t.Fatalf("after resume %+v %v", r, err)
	}
}

// waitRunning polls until step w is running with a start time after
// `after` (i.e. it was (re-)executed by this engine) and returns it.
func waitRunning(t *testing.T, eng *workflow.Engine, id string, after time.Time) time.Time {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if r, _ := eng.Get(context.Background(), id); r != nil && r.Steps["w"].Status == workflow.StepRunning &&
			r.Steps["w"].StartedAt.After(after) {
			return r.Steps["w"].StartedAt
		}
		if time.Now().After(deadline) {
			t.Fatal("never running")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
