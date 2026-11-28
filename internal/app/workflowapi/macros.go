package workflowapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/expr"
	"github.com/perrosenlind/consoleserver/internal/app/macro"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/app/workflow/clock"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Macro run states.
const (
	MacroRunRunning   = "running"
	MacroRunSucceeded = "succeeded"
	MacroRunFailed    = "failed"
	MacroRunCancelled = "cancelled"
)

// macroRunPrefix marks macro run ids (distinguishes them from workflow
// runs in MCP get_run/cancel_run).
const macroRunPrefix = "mr-"

type macroView struct {
	*macro.Macro
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type macroInput struct {
	macro.Macro
	Enabled   *bool      `json:"enabled,omitempty"`
	CreatedAt *time.Time `json:"created_at,omitempty"` // read-only; ignored
	UpdatedAt *time.Time `json:"updated_at,omitempty"` // read-only; ignored
	StepCount *int       `json:"step_count,omitempty"` // read-only (list items); ignored
}

// MacroSummary is a list item.
type MacroSummary struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Vendor      string            `json:"vendor,omitempty"`
	Vars        map[string]string `json:"vars,omitempty"`
	Enabled     bool              `json:"enabled"`
	StepCount   int               `json:"step_count"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

func macroViewOf(r MacroRecord) macroView {
	return macroView{Macro: r.Macro, Enabled: r.Enabled, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
}

func macroSummaryOf(r MacroRecord) MacroSummary {
	return MacroSummary{ID: r.Macro.ID, Name: r.Macro.Name, Description: r.Macro.Description, Vendor: r.Macro.Vendor,
		Vars: r.Macro.Vars, Enabled: r.Enabled, StepCount: len(r.Macro.Steps), CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
}

// macroListItem is a REST list item: the full macro plus step_count.
type macroListItem struct {
	macroView
	StepCount int `json:"step_count"`
}

// filterMacroRecords applies the vendor and free-text filters.
func filterMacroRecords(recs []MacroRecord, vendor, q string) []MacroRecord {
	q = strings.ToLower(q)
	out := make([]MacroRecord, 0, len(recs))
	for _, r := range recs {
		if vendor != "" && r.Macro.Vendor != "" && !strings.EqualFold(r.Macro.Vendor, vendor) {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(r.Macro.Name+" "+r.Macro.Description), q) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// filterMacros returns MCP summaries.
func filterMacros(recs []MacroRecord, vendor, q string) []MacroSummary {
	recs = filterMacroRecords(recs, vendor, q)
	out := make([]MacroSummary, 0, len(recs))
	for _, r := range recs {
		out = append(out, macroSummaryOf(r))
	}
	return out
}

func (h *Handler) listMacros(w http.ResponseWriter, r *http.Request) {
	if _, ok := restx.Allow(h.d.Authz, w, r, "macro.list", "macro"); !ok {
		return
	}
	if !checkQuery(w, r, "limit", "cursor", "vendor", "q") {
		return
	}
	q, ok := restx.ParsePage(w, r)
	if !ok {
		return
	}
	recs, err := h.d.Macros.List(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	recs = filterMacroRecords(recs, r.URL.Query().Get("vendor"), r.URL.Query().Get("q"))
	items := make([]macroListItem, 0, len(recs))
	for _, rec := range recs {
		items = append(items, macroListItem{macroView: macroViewOf(rec), StepCount: len(rec.Macro.Steps)})
	}
	restx.WriteJSON(w, http.StatusOK, restx.Paginate(items, func(s macroListItem) string { return s.Macro.ID }, q))
}

func prepareMacro(in *macroInput, id string) (*macro.Macro, error) {
	m := in.Macro
	if m.ID != "" && m.ID != id {
		return nil, restx.InvalidField("id", "does not match the path")
	}
	m.ID = id
	if !idPattern.MatchString(m.ID) {
		return nil, restx.InvalidField("id", "must match "+idPattern.String())
	}
	if err := m.Validate(); err != nil {
		return nil, apiErr(err)
	}
	return &m, nil
}

func (h *Handler) createMacro(w http.ResponseWriter, r *http.Request) {
	if _, ok := restx.Allow(h.d.Authz, w, r, "macro.create", "macro"); !ok {
		return
	}
	var in macroInput
	if !restx.Decode(w, r, &in, false) {
		return
	}
	id := in.Macro.ID
	if id == "" {
		id = newDocID("mc-")
	}
	m, err := prepareMacro(&in, id)
	if err != nil {
		writeErr(w, err)
		return
	}
	rec, err := h.d.Macros.Create(r.Context(), m, in.Enabled == nil || *in.Enabled)
	if err != nil {
		writeErr(w, err)
		return
	}
	w.Header().Set("Location", "/api/v1/macros/"+m.ID)
	restx.WriteJSON(w, http.StatusCreated, macroViewOf(rec))
}

func (h *Handler) loadMacro(w http.ResponseWriter, r *http.Request, action string) (MacroRecord, bool) {
	id := r.PathValue("id")
	if _, ok := restx.Allow(h.d.Authz, w, r, action, "macro:"+id); !ok {
		return MacroRecord{}, false
	}
	rec, err := h.d.Macros.Get(r.Context(), id)
	if err != nil {
		writeErr(w, notFoundAs(err, "macro", id))
		return MacroRecord{}, false
	}
	return rec, true
}

func (h *Handler) getMacro(w http.ResponseWriter, r *http.Request) {
	rec, ok := h.loadMacro(w, r, "macro.get")
	if !ok {
		return
	}
	restx.WriteJSON(w, http.StatusOK, macroViewOf(rec))
}

func (h *Handler) replaceMacro(w http.ResponseWriter, r *http.Request, old MacroRecord, in *macroInput) {
	m, err := prepareMacro(in, old.Macro.ID)
	if err != nil {
		writeErr(w, err)
		return
	}
	enabled := old.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	rec, err := h.d.Macros.Update(r.Context(), m, enabled)
	if err != nil {
		writeErr(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, macroViewOf(rec))
}

func (h *Handler) putMacro(w http.ResponseWriter, r *http.Request) {
	old, ok := h.loadMacro(w, r, "macro.update")
	if !ok {
		return
	}
	var in macroInput
	if !restx.Decode(w, r, &in, false) {
		return
	}
	h.replaceMacro(w, r, old, &in)
}

func (h *Handler) patchMacro(w http.ResponseWriter, r *http.Request) {
	old, ok := h.loadMacro(w, r, "macro.update")
	if !ok {
		return
	}
	patch, ok := readPatch(w, r)
	if !ok {
		return
	}
	cur, err := json.Marshal(macroViewOf(old))
	if err != nil {
		writeErr(w, err)
		return
	}
	merged, err := mergePatch(cur, patch)
	if err != nil {
		writeErr(w, restx.Invalid("invalid patch: "+err.Error()))
		return
	}
	var in macroInput
	if err := decodeStrict(merged, &in); err != nil {
		writeErr(w, err)
		return
	}
	h.replaceMacro(w, r, old, &in)
}

func (h *Handler) deleteMacro(w http.ResponseWriter, r *http.Request) {
	old, ok := h.loadMacro(w, r, "macro.delete")
	if !ok {
		return
	}
	if err := h.d.Macros.Delete(r.Context(), old.Macro.ID); err != nil {
		writeErr(w, notFoundAs(err, "macro", old.Macro.ID))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// MacroRunRequest is the body of POST /macros/{id}/run. Exactly one target
// form is used: session_id and/or session_ids, device, or device_group.
type MacroRunRequest struct {
	SessionID   string            `json:"session_id,omitempty"`
	SessionIDs  []string          `json:"session_ids,omitempty"`
	Device      string            `json:"device,omitempty"`       // device id → its session (Deps.DeviceSession)
	DeviceGroup string            `json:"device_group,omitempty"` // group id → members (Deps.GroupMembers)
	Vars        map[string]string `json:"vars,omitempty"`
	Inputs      map[string]any    `json:"inputs,omitempty"` // visible to templates as inputs.*
	DryRun      bool              `json:"dry_run,omitempty"`
	// Async returns 202 {run_id} immediately instead of waiting for the result.
	Async bool `json:"async,omitempty"`
}

func (q MacroRunRequest) sessions() ([]string, error) {
	ids := slices.Clone(q.SessionIDs)
	if q.SessionID != "" {
		ids = append([]string{q.SessionID}, ids...)
	}
	return dedupTargets(ids, "session_id", "session_id or session_ids required")
}

func dedupTargets(ids []string, field, missing string) ([]string, error) {
	var out []string
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil, restx.InvalidField(field, missing)
	}
	if len(out) > MaxMacroTargets {
		return nil, restx.InvalidField(field, fmt.Sprintf("at most %d targets", MaxMacroTargets))
	}
	return out, nil
}

// resolveTargets maps the request to macro targets. With open=false
// (dry runs) devices are not mapped to sessions, so nothing is opened.
func (h *Handler) resolveTargets(ctx context.Context, q MacroRunRequest, open bool) ([]macro.Target, error) {
	forms := 0
	for _, set := range []bool{q.SessionID != "" || len(q.SessionIDs) > 0, q.Device != "", q.DeviceGroup != ""} {
		if set {
			forms++
		}
	}
	if forms > 1 {
		return nil, restx.Invalid("use only one of session_id/session_ids, device or device_group")
	}
	var devices []string
	switch {
	case q.Device != "":
		devices = []string{q.Device}
	case q.DeviceGroup != "":
		if h.d.GroupMembers == nil {
			return nil, contracts.Errf(contracts.ErrUnavailable, "device group targets are not configured")
		}
		members, err := h.d.GroupMembers(ctx, q.DeviceGroup)
		if err != nil {
			return nil, err
		}
		if devices, err = dedupTargets(members, "device_group", "device group has no members"); err != nil {
			return nil, err
		}
	default:
		ids, err := q.sessions()
		if err != nil {
			return nil, err
		}
		out := make([]macro.Target, len(ids))
		for i, id := range ids {
			out[i] = h.target(ctx, "", id)
		}
		return out, nil
	}
	out := make([]macro.Target, 0, len(devices))
	for _, dev := range devices {
		if !open {
			out = append(out, macro.Target{DeviceID: dev})
			continue
		}
		if h.d.DeviceSession == nil {
			return nil, contracts.Errf(contracts.ErrUnavailable, "device targets are not configured")
		}
		sid, err := h.d.DeviceSession(ctx, dev)
		if err != nil {
			return nil, err
		}
		out = append(out, h.target(ctx, dev, sid))
	}
	return out, nil
}

func (h *Handler) target(ctx context.Context, device, session string) macro.Target {
	t := macro.Target{DeviceID: device, SessionID: session}
	if h.d.SessionVendor != nil {
		t.Vendor = h.d.SessionVendor(ctx, session)
	}
	return t
}

func targetNames(ts []macro.Target) []string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.SessionID
		if out[i] == "" {
			out[i] = "device:" + t.DeviceID
		}
	}
	return out
}

// MacroImpact is a macro dry-run preview.
type MacroImpact struct {
	MacroID     string               `json:"macro_id"`
	Sessions    []string             `json:"sessions"`
	Commands    []MacroCommandImpact `json:"commands"`
	Destructive bool                 `json:"destructive"`
	Blocked     bool                 `json:"blocked"`
}

// MacroCommandImpact is one command the macro would send.
type MacroCommandImpact struct {
	macro.PreviewCommand
	Risk    []workflow.RiskMatch `json:"risk,omitempty"`
	Blocked bool                 `json:"blocked,omitempty"`
}

func (h *Handler) macroImpact(m *macro.Macro, sessions []string, vars map[string]string) MacroImpact {
	v := map[string]any{}
	for k, s := range m.Vars {
		v[k] = s
	}
	for k, s := range vars {
		v[k] = s
	}
	imp := MacroImpact{MacroID: m.ID, Sessions: sessions, Commands: []MacroCommandImpact{}}
	for _, c := range m.SentCommands(expr.Env{"vars": v, "inputs": map[string]any{}}) {
		ci := MacroCommandImpact{PreviewCommand: c}
		if h.d.Risk != nil && !c.Unresolved {
			ci.Risk = h.d.Risk.Evaluate(c.Text, m.Vendor, "")
			for _, rm := range ci.Risk {
				imp.Destructive = true
				if rm.Action == contracts.RiskBlock {
					ci.Blocked, imp.Blocked = true, true
				}
			}
		}
		imp.Commands = append(imp.Commands, ci)
	}
	return imp
}

// startMacro runs a stored macro asynchronously on targets.
func (h *Handler) startMacro(rec MacroRecord, targets []macro.Target, vars map[string]string, inputs map[string]any, p contracts.Principal) (MacroRun, error) {
	if !rec.Enabled {
		return MacroRun{}, &contracts.Error{Code: contracts.ErrConflict, Message: "macro is disabled", Details: map[string]any{"reason": "disabled"}}
	}
	src := contracts.SourceMacro
	if p.Source == contracts.SourceMCP {
		src = contracts.SourceMCP // risk-checked as MCP (ADR-024)
	}
	opts := macro.Options{Source: src, PrincipalName: p.Name, Vars: vars, Inputs: inputs}
	return h.macros.start(h.d.MacroRunner, rec.Macro, targets, opts, p)
}

// macroRunResult is the synchronous response for one target: the
// macro.Result plus run id and target.
type macroRunResult struct {
	*macro.Result
	RunID  string       `json:"run_id"`
	Target macro.Target `json:"target"`
}

// macroGroupResult is the synchronous response for several targets. It
// is shaped like macro.Result (aggregate status, transcripts concatenated
// with a header per target) and carries per-target results.
type macroGroupResult struct {
	RunID      string              `json:"run_id"`
	MacroID    string              `json:"macro_id"`
	SessionID  string              `json:"session_id"`
	Status     string              `json:"status"`
	Error      string              `json:"error,omitempty"`
	FailedStep int                 `json:"failed_step"`
	Vars       map[string]string   `json:"vars"`
	Transcript []macro.Entry       `json:"transcript"`
	StartedAt  time.Time           `json:"started_at"`
	FinishedAt time.Time           `json:"finished_at"`
	Results    []MacroTargetResult `json:"results"`
}

func resultOf(run MacroRun, tr MacroTargetResult) *macro.Result {
	if tr.Result != nil {
		return tr.Result
	}
	return &macro.Result{MacroID: run.MacroID, SessionID: tr.Target.SessionID, Status: macro.StatusFailed, Error: tr.Error,
		FailedStep: -1, Vars: map[string]string{}, Transcript: []macro.Entry{}, StartedAt: run.CreatedAt, FinishedAt: run.FinishedAt}
}

func syncResult(run MacroRun) any {
	if len(run.Results) == 1 {
		return macroRunResult{Result: resultOf(run, run.Results[0]), RunID: run.ID, Target: run.Results[0].Target}
	}
	g := macroGroupResult{RunID: run.ID, MacroID: run.MacroID, Status: run.State, Error: run.Error, FailedStep: -1,
		Vars: map[string]string{}, Transcript: []macro.Entry{}, StartedAt: run.CreatedAt, FinishedAt: run.FinishedAt, Results: run.Results}
	for _, tr := range run.Results {
		name := tr.Target.SessionID
		if tr.Target.DeviceID != "" {
			name = tr.Target.DeviceID + " (" + name + ")"
		}
		res := resultOf(run, tr)
		g.Transcript = append(g.Transcript, macro.Entry{TS: res.StartedAt, Kind: macro.EntryInfo, Step: -1, Text: "== " + name + ": " + string(res.Status) + " ==\n"})
		g.Transcript = append(g.Transcript, res.Transcript...)
	}
	return g
}

func (h *Handler) runMacro(w http.ResponseWriter, r *http.Request) {
	rec, ok := h.loadMacro(w, r, "macro.run")
	if !ok {
		return
	}
	var body MacroRunRequest
	if !restx.Decode(w, r, &body, false) {
		return
	}
	dry := body.DryRun || r.Header.Get(HeaderDryRun) == "1"
	targets, err := h.resolveTargets(r.Context(), body, !dry)
	if err != nil {
		writeErr(w, err)
		return
	}
	if dry {
		restx.WriteJSON(w, http.StatusOK, map[string]any{"dry_run": true, "impact": h.macroImpact(rec.Macro, targetNames(targets), body.Vars)})
		return
	}
	run, err := h.startMacro(rec, targets, body.Vars, body.Inputs, restx.Principal(r))
	if err != nil {
		writeErr(w, err)
		return
	}
	w.Header().Set("Location", "/api/v1/macro-runs/"+run.ID)
	if !body.Async {
		// Wait for the result (bounded by the macro's MaxDuration); if the
		// client goes away the run continues and stays under /macro-runs.
		if done, ok := h.macros.wait(r.Context(), run.ID); ok && done.State != MacroRunRunning {
			restx.WriteJSON(w, http.StatusOK, syncResult(done))
			return
		}
	}
	restx.WriteJSON(w, http.StatusAccepted, map[string]any{"run_id": run.ID, "macro_id": run.MacroID, "state": run.State,
		"links": map[string]string{"self": "/api/v1/macro-runs/" + run.ID, "cancel": "/api/v1/macro-runs/" + run.ID + "/cancel"}})
}

func (h *Handler) listMacroRuns(w http.ResponseWriter, r *http.Request) {
	if _, ok := restx.Allow(h.d.Authz, w, r, "macro.list_runs", "macro_run"); !ok {
		return
	}
	if !checkQuery(w, r, "limit", "cursor", "macro_id", "state") {
		return
	}
	q, ok := restx.ParsePage(w, r)
	if !ok {
		return
	}
	mid, state := r.URL.Query().Get("macro_id"), r.URL.Query().Get("state")
	all := h.macros.list()
	items := make([]MacroRun, 0, len(all))
	for _, run := range all {
		if (mid == "" || run.MacroID == mid) && (state == "" || run.State == state) {
			items = append(items, run)
		}
	}
	restx.WriteJSON(w, http.StatusOK, paginateDesc(items, func(m MacroRun) string { return timeKey(m.CreatedAt, m.ID) }, q))
}

func (h *Handler) getMacroRun(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := restx.Allow(h.d.Authz, w, r, "macro.get_run", "macro_run:"+id); !ok {
		return
	}
	run, ok := h.macros.get(id)
	if !ok {
		writeErr(w, restx.NotFound("macro_run", id))
		return
	}
	restx.WriteJSON(w, http.StatusOK, run)
}

func (h *Handler) cancelMacroRun(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := restx.Allow(h.d.Authz, w, r, "macro.cancel_run", "macro_run:"+id); !ok {
		return
	}
	if err := h.macros.cancel(id); err != nil {
		writeErr(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusAccepted, map[string]any{"run_id": id, "state": "cancelling"})
}

// ---------------------------------------------------------------------------
// macro run tracker

// MacroRun is an asynchronous macro execution on one or more sessions.
type MacroRun struct {
	ID         string              `json:"id"`
	MacroID    string              `json:"macro_id"`
	MacroName  string              `json:"macro_name"`
	State      string              `json:"state"`
	Error      string              `json:"error,omitempty"`
	Principal  contracts.Principal `json:"principal"`
	Targets    []macro.Target      `json:"targets"`
	Results    []MacroTargetResult `json:"results"`
	CreatedAt  time.Time           `json:"created_at"`
	FinishedAt time.Time           `json:"finished_at,omitzero"`
}

// MacroTargetResult is the outcome on one session.
type MacroTargetResult struct {
	Target macro.Target  `json:"target"`
	Result *macro.Result `json:"result,omitempty"`
	Error  string        `json:"error,omitempty"`
}

type macroRunEntry struct {
	run    MacroRun
	cancel context.CancelFunc
	done   chan struct{}
}

type macroRuns struct {
	mu          sync.Mutex
	runs        map[string]*macroRunEntry
	order       []string // creation order, oldest first
	maxRetained int
	sem         chan struct{}
	clk         clock.Clock
	ctx         context.Context
	stop        context.CancelFunc
	wg          sync.WaitGroup
	closed      bool
}

func newMacroRuns(maxConcurrent, maxRetained int, clk clock.Clock) *macroRuns {
	ctx, stop := context.WithCancel(context.Background())
	return &macroRuns{runs: map[string]*macroRunEntry{}, maxRetained: maxRetained,
		sem: make(chan struct{}, maxConcurrent), clk: clk, ctx: ctx, stop: stop}
}

func (t *macroRuns) start(rn *macro.Runner, m *macro.Macro, targets []macro.Target, opts macro.Options, p contracts.Principal) (MacroRun, error) {
	select {
	case t.sem <- struct{}{}:
	default:
		return MacroRun{}, &contracts.Error{Code: contracts.ErrResourceLimit,
			Message: fmt.Sprintf("too many concurrent macro runs (max %d)", cap(t.sem)), Details: map[string]any{"limit": cap(t.sem)}}
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		<-t.sem
		return MacroRun{}, contracts.Errf(contracts.ErrUnavailable, "macro runner stopped")
	}
	id := newDocID(macroRunPrefix)
	ctx, cancel := context.WithCancel(t.ctx)
	e := &macroRunEntry{cancel: cancel, done: make(chan struct{}), run: MacroRun{
		ID: id, MacroID: m.ID, MacroName: m.Name, State: MacroRunRunning, Principal: p,
		Targets: targets, Results: []MacroTargetResult{}, CreatedAt: t.clk.Now()}}
	t.runs[id] = e
	t.order = append(t.order, id)
	t.evictLocked()
	t.wg.Add(1)
	snap := e.run
	t.mu.Unlock()
	opts.ClientID = "macro-" + id
	go t.exec(ctx, e, rn, m, targets, opts)
	return snap, nil
}

func (t *macroRuns) exec(ctx context.Context, e *macroRunEntry, rn *macro.Runner, m *macro.Macro, targets []macro.Target, opts macro.Options) {
	defer t.wg.Done()
	defer func() { <-t.sem }()
	defer e.cancel()
	res := rn.RunGroup(ctx, targets, m, opts, DefaultMaxConcurrentMacroRuns)
	out := make([]MacroTargetResult, len(res))
	state := MacroRunSucceeded
	var firstErr string
	for i, tr := range res {
		out[i] = MacroTargetResult{Target: tr.Target, Result: trimResult(tr.Result)}
		if tr.Err != nil {
			out[i].Error = tr.Err.Error()
			if firstErr == "" {
				firstErr = tr.Err.Error()
			}
		}
		st := macro.StatusFailed
		if tr.Result != nil {
			st = tr.Result.Status
		} else if tr.Err == nil {
			st = macro.StatusSucceeded
		}
		switch {
		case st == macro.StatusCancelled || errors.Is(ctx.Err(), context.Canceled):
			if state != MacroRunFailed {
				state = MacroRunCancelled
			}
		case st != macro.StatusSucceeded || tr.Err != nil:
			state = MacroRunFailed
		}
	}
	t.mu.Lock()
	e.run.Results, e.run.State, e.run.Error, e.run.FinishedAt = out, state, firstErr, t.clk.Now()
	close(e.done)
	t.mu.Unlock()
}

// trimResult bounds a retained transcript to its newest maxMacroResultText
// bytes.
func trimResult(r *macro.Result) *macro.Result {
	if r == nil {
		return nil
	}
	c := *r
	total, start := 0, len(c.Transcript)
	for i := len(c.Transcript) - 1; i >= 0; i-- {
		if total+len(c.Transcript[i].Text) > maxMacroResultText {
			break
		}
		total += len(c.Transcript[i].Text)
		start = i
	}
	if start > 0 {
		c.Transcript = slices.Clone(c.Transcript[start:])
		c.Truncated = true
	}
	return &c
}

// evictLocked drops the oldest finished runs beyond maxRetained.
func (t *macroRuns) evictLocked() {
	for i := 0; len(t.runs) > t.maxRetained && i < len(t.order); {
		id := t.order[i]
		e := t.runs[id]
		if e != nil && e.run.State == MacroRunRunning {
			i++
			continue
		}
		delete(t.runs, id)
		t.order = slices.Delete(t.order, i, i+1)
	}
}

func (t *macroRuns) get(id string) (MacroRun, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.runs[id]
	if e == nil {
		return MacroRun{}, false
	}
	return e.run, true
}

func (t *macroRuns) list() []MacroRun {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]MacroRun, 0, len(t.order))
	for i := len(t.order) - 1; i >= 0; i-- {
		if e := t.runs[t.order[i]]; e != nil {
			out = append(out, e.run)
		}
	}
	return out
}

func (t *macroRuns) cancel(id string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.runs[id]
	if e == nil {
		return restx.NotFound("macro_run", id)
	}
	if e.run.State != MacroRunRunning {
		return contracts.Errf(contracts.ErrConflict, "macro run already finished")
	}
	e.cancel()
	return nil
}

// wait blocks until the run finishes or ctx ends, then returns its state.
func (t *macroRuns) wait(ctx context.Context, id string) (MacroRun, bool) {
	t.mu.Lock()
	e := t.runs[id]
	t.mu.Unlock()
	if e == nil {
		return MacroRun{}, false
	}
	select {
	case <-e.done:
	case <-ctx.Done():
	}
	return t.get(id)
}

func (t *macroRuns) close() {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	t.stop()
	t.wg.Wait()
}
