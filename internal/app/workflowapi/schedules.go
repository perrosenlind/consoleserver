package workflowapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/app/schedule"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Schedule preview bounds.
const (
	defaultPreviewCount = 5
	maxPreviewCount     = 100
)

// NewScheduleTrigger adapts the engine to schedule.Trigger: it loads the
// workflow from wf, refuses disabled ones, unwraps {secret_id} inputs and
// queues a run attributed to the scheduler (Trigger.Type "schedule").
func NewScheduleTrigger(e *workflow.Engine, wf *WorkflowStore) schedule.Trigger {
	return &scheduleTrigger{e: e, wf: wf}
}

type scheduleTrigger struct {
	e  *workflow.Engine
	wf *WorkflowStore
}

func (t *scheduleTrigger) TriggerWorkflow(ctx context.Context, req schedule.TriggerRequest) (string, error) {
	rec, err := t.wf.Get(ctx, req.WorkflowID)
	if err != nil {
		return "", err
	}
	if !rec.Enabled {
		return "", contracts.Errf(contracts.ErrConflict, "workflow is disabled")
	}
	in, err := unwrapSecrets(rec.Definition, req.Inputs, nil)
	if err != nil {
		return "", err
	}
	run, err := t.e.Start(ctx, rec.Definition, in, workflow.Trigger{Type: "schedule", ScheduleID: req.ScheduleID,
		Principal: contracts.Principal{Name: "scheduler", Source: contracts.SourceSystem}})
	if err != nil {
		return "", err
	}
	return run.ID, nil
}

type scheduleInput struct {
	schedule.Schedule
	Enabled *bool `json:"enabled,omitempty"` // shadows Schedule.Enabled; default true on create
}

// checkScheduleTarget verifies the workflow exists and the stored inputs
// are valid for it.
func (h *Handler) checkScheduleTarget(ctx context.Context, sc *schedule.Schedule) error {
	if sc.WorkflowID == "" {
		return restx.InvalidField("workflow_id", "required")
	}
	rec, err := h.d.Workflows.Get(ctx, sc.WorkflowID)
	if err != nil {
		if ce := restx.AsError(err); ce != nil && ce.Code == contracts.ErrNotFound {
			return restx.InvalidField("workflow_id", "workflow "+sc.WorkflowID+" not found")
		}
		return err
	}
	sc.WorkflowID = rec.Definition.ID // resolve name:<name>
	in, err := unwrapSecrets(rec.Definition, sc.Inputs, h.bareSecret(ctx))
	if err != nil {
		return err
	}
	if _, err := rec.Definition.CoerceInputs(in); err != nil {
		return apiErr(err)
	}
	// Store secrets in the canonical {secret_id} form the trigger expects.
	for _, def := range rec.Definition.Inputs {
		if ref, ok := in[def.Name].(string); ok && def.Type == workflow.InputSecret {
			sc.Inputs[def.Name] = map[string]any{"secret_id": ref}
		}
	}
	return nil
}

func (h *Handler) listSchedules(w http.ResponseWriter, r *http.Request) {
	if _, ok := restx.Allow(h.d.Authz, w, r, "schedule.list", "schedule"); !ok {
		return
	}
	if !checkQuery(w, r, "limit", "cursor", "workflow_id", "enabled") {
		return
	}
	q, ok := restx.ParsePage(w, r)
	if !ok {
		return
	}
	var enabled *bool
	if s := r.URL.Query().Get("enabled"); s != "" {
		b, err := strconv.ParseBool(s)
		if err != nil {
			writeErr(w, restx.InvalidField("enabled", "must be true or false"))
			return
		}
		enabled = &b
	}
	items := filterSchedules(h.d.Scheduler.List(), r.URL.Query().Get("workflow_id"), enabled)
	restx.WriteJSON(w, http.StatusOK, restx.Paginate(items, func(s schedule.Schedule) string { return s.ID }, q))
}

func filterSchedules(all []schedule.Schedule, workflowID string, enabled *bool) []schedule.Schedule {
	out := make([]schedule.Schedule, 0, len(all))
	for _, sc := range all {
		if (workflowID == "" || sc.WorkflowID == workflowID) && (enabled == nil || sc.Enabled == *enabled) {
			out = append(out, sc)
		}
	}
	return out
}

func (h *Handler) createSchedule(w http.ResponseWriter, r *http.Request) {
	if _, ok := restx.Allow(h.d.Authz, w, r, "schedule.create", "schedule"); !ok {
		return
	}
	var in scheduleInput
	if !restx.Decode(w, r, &in, false) {
		return
	}
	sc := in.Schedule
	sc.Enabled = in.Enabled == nil || *in.Enabled
	if err := h.checkScheduleTarget(r.Context(), &sc); err != nil {
		writeErr(w, err)
		return
	}
	out, err := h.d.Scheduler.Add(r.Context(), sc)
	if err != nil {
		writeErr(w, err)
		return
	}
	w.Header().Set("Location", "/api/v1/schedules/"+out.ID)
	restx.WriteJSON(w, http.StatusCreated, out)
}

// findSchedule resolves an id or name:<name>.
func (h *Handler) findSchedule(id string) (schedule.Schedule, error) {
	if n, ok := strings.CutPrefix(id, "name:"); ok {
		for _, sc := range h.d.Scheduler.List() {
			if sc.Name == n {
				return sc, nil
			}
		}
		return schedule.Schedule{}, restx.NotFound("schedule", id)
	}
	sc, err := h.d.Scheduler.Get(id)
	if err != nil {
		return sc, notFoundAs(err, "schedule", id)
	}
	return sc, nil
}

func (h *Handler) loadSchedule(w http.ResponseWriter, r *http.Request, action string) (schedule.Schedule, bool) {
	id := r.PathValue("id")
	if _, ok := restx.Allow(h.d.Authz, w, r, action, "schedule:"+id); !ok {
		return schedule.Schedule{}, false
	}
	sc, err := h.findSchedule(id)
	if err != nil {
		writeErr(w, err)
		return sc, false
	}
	return sc, true
}

func (h *Handler) getSchedule(w http.ResponseWriter, r *http.Request) {
	sc, ok := h.loadSchedule(w, r, "schedule.get")
	if !ok {
		return
	}
	restx.WriteJSON(w, http.StatusOK, sc)
}

func (h *Handler) replaceSchedule(w http.ResponseWriter, r *http.Request, old schedule.Schedule, in *scheduleInput) {
	sc := in.Schedule
	if sc.ID != "" && sc.ID != old.ID {
		writeErr(w, restx.InvalidField("id", "does not match the path"))
		return
	}
	sc.ID = old.ID
	sc.Enabled = old.Enabled
	if in.Enabled != nil {
		sc.Enabled = *in.Enabled
	}
	if err := h.checkScheduleTarget(r.Context(), &sc); err != nil {
		writeErr(w, err)
		return
	}
	out, err := h.d.Scheduler.Update(r.Context(), sc)
	if err != nil {
		writeErr(w, notFoundAs(err, "schedule", old.ID))
		return
	}
	restx.WriteJSON(w, http.StatusOK, out)
}

func (h *Handler) putSchedule(w http.ResponseWriter, r *http.Request) {
	old, ok := h.loadSchedule(w, r, "schedule.update")
	if !ok {
		return
	}
	var in scheduleInput
	if !restx.Decode(w, r, &in, false) {
		return
	}
	h.replaceSchedule(w, r, old, &in)
}

func (h *Handler) patchSchedule(w http.ResponseWriter, r *http.Request) {
	old, ok := h.loadSchedule(w, r, "schedule.update")
	if !ok {
		return
	}
	patch, ok := readPatch(w, r)
	if !ok {
		return
	}
	cur, err := json.Marshal(old)
	if err != nil {
		writeErr(w, err)
		return
	}
	merged, err := mergePatch(cur, patch)
	if err != nil {
		writeErr(w, restx.Invalid("invalid patch: "+err.Error()))
		return
	}
	var in scheduleInput
	if err := decodeStrict(merged, &in); err != nil {
		writeErr(w, err)
		return
	}
	h.replaceSchedule(w, r, old, &in)
}

func (h *Handler) deleteSchedule(w http.ResponseWriter, r *http.Request) {
	sc, ok := h.loadSchedule(w, r, "schedule.delete")
	if !ok {
		return
	}
	if err := h.d.Scheduler.Delete(r.Context(), sc.ID); err != nil {
		writeErr(w, notFoundAs(err, "schedule", sc.ID))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) setScheduleEnabled(w http.ResponseWriter, r *http.Request, on bool) {
	action := "schedule.disable"
	if on {
		action = "schedule.enable"
	}
	sc, ok := h.loadSchedule(w, r, action)
	if !ok {
		return
	}
	out, err := h.d.Scheduler.SetEnabled(r.Context(), sc.ID, on)
	if err != nil {
		writeErr(w, notFoundAs(err, "schedule", sc.ID))
		return
	}
	restx.WriteJSON(w, http.StatusOK, out)
}

func (h *Handler) enableSchedule(w http.ResponseWriter, r *http.Request) {
	h.setScheduleEnabled(w, r, true)
}
func (h *Handler) disableSchedule(w http.ResponseWriter, r *http.Request) {
	h.setScheduleEnabled(w, r, false)
}

// Upcoming is the body of the next/preview endpoints (times = items; the
// editor reads times).
type Upcoming struct {
	Items []time.Time `json:"items"`
	Times []time.Time `json:"times"`
}

func parseCount(s string) (int, error) {
	if s == "" {
		return defaultPreviewCount, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > maxPreviewCount {
		return 0, restx.InvalidField("count", "must be 1.."+strconv.Itoa(maxPreviewCount))
	}
	return n, nil
}

func (h *Handler) upcoming(sc *schedule.Schedule, n int) Upcoming {
	items := schedule.Preview(sc, h.clk.Now(), n)
	if items == nil {
		items = []time.Time{}
	}
	return Upcoming{Items: items, Times: items}
}

func (h *Handler) nextSchedule(w http.ResponseWriter, r *http.Request) {
	sc, ok := h.loadSchedule(w, r, "schedule.next")
	if !ok {
		return
	}
	if !checkQuery(w, r, "count") {
		return
	}
	n, err := parseCount(r.URL.Query().Get("count"))
	if err != nil {
		writeErr(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, h.upcoming(&sc, n))
}

func (h *Handler) previewSchedule(w http.ResponseWriter, r *http.Request) {
	if _, ok := restx.Allow(h.d.Authz, w, r, "schedule.preview", "schedule"); !ok {
		return
	}
	var body struct {
		schedule.Schedule
		Count  int                `json:"count,omitempty"`
		Nested *schedule.Schedule `json:"schedule,omitempty"` // editor form {schedule, n}
		N      int                `json:"n,omitempty"`
	}
	if !restx.Decode(w, r, &body, false) {
		return
	}
	n := max(body.Count, body.N)
	if n == 0 {
		n = defaultPreviewCount
	}
	if body.Nested != nil {
		body.Schedule = *body.Nested
	}
	if n < 1 || n > maxPreviewCount {
		writeErr(w, restx.InvalidField("count", "must be 1.."+strconv.Itoa(maxPreviewCount)))
		return
	}
	sc := body.Schedule
	if sc.WorkflowID == "" {
		sc.WorkflowID = "preview" // not needed to compute fire times
	}
	if sc.CreatedAt.IsZero() {
		sc.CreatedAt = h.clk.Now() // interval anchor when start_at is unset
	}
	if err := schedule.Validate(&sc); err != nil {
		writeErr(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, h.upcoming(&sc, n))
}
