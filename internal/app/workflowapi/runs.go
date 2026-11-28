package workflowapi

import (
	"net/http"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// RunSummary is a run list item (no definition or step outputs).
type RunSummary struct {
	ID           string                      `json:"id"`
	WorkflowID   string                      `json:"workflow_id"`
	WorkflowName string                      `json:"workflow_name"`
	Status       workflow.RunStatus          `json:"status"`
	State        workflow.RunStatus          `json:"state"` // same as status (docs/06 name)
	Error        string                      `json:"error,omitempty"`
	Trigger      workflow.Trigger            `json:"trigger"`
	StepCounts   map[workflow.StepStatus]int `json:"step_counts"`
	CreatedAt    time.Time                   `json:"created_at"`
	StartedAt    time.Time                   `json:"started_at,omitzero"`
	FinishedAt   time.Time                   `json:"finished_at,omitzero"`
	Resumed      int                         `json:"resumed,omitempty"`
}

func runSummary(r *workflow.Run) RunSummary {
	counts := map[workflow.StepStatus]int{}
	for _, st := range r.Steps {
		if st != nil {
			counts[st.Status]++
		}
	}
	return RunSummary{ID: r.ID, WorkflowID: r.WorkflowID, WorkflowName: r.WorkflowName, Status: r.Status, State: r.Status, Error: r.Error,
		Trigger: r.Trigger, StepCounts: counts, CreatedAt: r.CreatedAt, StartedAt: r.StartedAt, FinishedAt: r.FinishedAt, Resumed: r.Resumed}
}

var runStates = []workflow.RunStatus{workflow.RunQueued, workflow.RunRunning, workflow.RunSucceeded, workflow.RunFailed, workflow.RunCancelled}

// parseStates parses a comma-separated ?state= list.
func parseStates(s string) (map[workflow.RunStatus]bool, error) {
	if s == "" {
		return nil, nil
	}
	out := map[workflow.RunStatus]bool{}
	for _, part := range strings.Split(s, ",") {
		st := workflow.RunStatus(strings.TrimSpace(part))
		ok := false
		for _, v := range runStates {
			ok = ok || v == st
		}
		if !ok {
			return nil, restx.InvalidField("state", "unknown state "+string(st))
		}
		out[st] = true
	}
	return out, nil
}

// listRunsFiltered returns runs newest first filtered by workflow and states.
func (h *Handler) listRunsFiltered(r *http.Request, workflowID string, states map[workflow.RunStatus]bool) ([]*workflow.Run, error) {
	unfinished := len(states) > 0
	for st := range states {
		unfinished = unfinished && !st.Terminal()
	}
	runs, err := h.d.Engine.List(r.Context(), workflow.RunFilter{WorkflowID: workflowID, Unfinished: unfinished, Limit: workflow.DefaultMaxRuns})
	if err != nil {
		return nil, err
	}
	if len(states) == 0 {
		return runs, nil
	}
	out := runs[:0]
	for _, run := range runs {
		if states[run.Status] {
			out = append(out, run)
		}
	}
	return out, nil
}

func (h *Handler) listRuns(w http.ResponseWriter, r *http.Request) {
	if _, ok := restx.Allow(h.d.Authz, w, r, "run.list", "run"); !ok {
		return
	}
	if !checkQuery(w, r, "limit", "cursor", "workflow_id", "state") {
		return
	}
	q, ok := restx.ParsePage(w, r)
	if !ok {
		return
	}
	states, err := parseStates(r.URL.Query().Get("state"))
	if err != nil {
		writeErr(w, err)
		return
	}
	wf := r.URL.Query().Get("workflow_id")
	if h.d.Runs != nil {
		h.listRunsKeyset(w, r, wf, states, q)
		return
	}
	runs, err := h.listRunsFiltered(r, wf, states)
	if err != nil {
		writeErr(w, err)
		return
	}
	items := make([]RunSummary, 0, len(runs))
	for _, run := range runs {
		items = append(items, runSummary(run))
	}
	restx.WriteJSON(w, http.StatusOK, paginateDesc(items, func(s RunSummary) string { return timeKey(s.CreatedAt, s.ID) }, q))
}

// listRunsKeyset pages directly in the RunStore (bounded memory).
func (h *Handler) listRunsKeyset(w http.ResponseWriter, r *http.Request, wf string, states map[workflow.RunStatus]bool, q restx.PageQuery) {
	var afterT time.Time
	var afterID string
	if q.After != "" {
		ts, id, ok := strings.Cut(q.After, "|")
		t, err := db.DecodeTime(ts)
		if !ok || err != nil || id == "" {
			writeErr(w, restx.InvalidField("cursor", "malformed"))
			return
		}
		afterT, afterID = t, id
	}
	unfinished := len(states) > 0
	for st := range states {
		unfinished = unfinished && !st.Terminal()
	}
	var keep func(*workflow.Run) bool
	if len(states) > 0 {
		keep = func(run *workflow.Run) bool { return states[run.Status] }
	}
	page, err := h.d.Runs.ListSummaries(r.Context(), wf, unfinished, keep, afterT, afterID, q.Limit)
	if err != nil {
		writeErr(w, err)
		return
	}
	out := contracts.Page[RunSummary]{Items: page.Items}
	if page.More && len(page.Items) > 0 {
		last := page.Items[len(page.Items)-1]
		out.NextCursor = restx.EncodeCursor(timeKey(last.CreatedAt, last.ID))
	}
	restx.WriteJSON(w, http.StatusOK, out)
}

func (h *Handler) getRun(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := restx.Allow(h.d.Authz, w, r, "run.get", "run:"+id); !ok {
		return
	}
	run, err := h.d.Engine.Get(r.Context(), id)
	if err != nil {
		writeErr(w, notFoundAs(err, "run", id))
		return
	}
	restx.WriteJSON(w, http.StatusOK, run)
}

func (h *Handler) cancelRun(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := restx.Allow(h.d.Authz, w, r, "run.cancel", "run:"+id); !ok {
		return
	}
	if err := h.d.Engine.Cancel(r.Context(), id); err != nil {
		writeErr(w, notFoundAs(err, "run", id))
		return
	}
	run, err := h.d.Engine.Get(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusAccepted, RunAccepted{Run: run, RunID: id, State: run.Status, Links: runLinks(id)})
}
