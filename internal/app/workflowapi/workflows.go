package workflowapi

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// HeaderDryRun turns POST /workflows/{id}/run into a dry run when "1".
const HeaderDryRun = "X-CSD-Dry-Run"

// workflowView is the wire form of a stored workflow: the definition
// fields plus metadata. PUT accepts it back unchanged (workflowInput).
type workflowView struct {
	*workflow.Definition
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type workflowInput struct {
	workflow.Definition
	Enabled   *bool      `json:"enabled,omitempty"`
	CreatedAt *time.Time `json:"created_at,omitempty"` // read-only; ignored
	UpdatedAt *time.Time `json:"updated_at,omitempty"` // read-only; ignored
	StepCount *int       `json:"step_count,omitempty"` // read-only (list items); ignored
}

// workflowListItem is a REST list item: the full definition (the editor
// shows step counts and uses inputs) plus step_count.
type workflowListItem struct {
	workflowView
	StepCount int `json:"step_count"`
}

// WorkflowSummary is an MCP list item.
type WorkflowSummary struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Description string           `json:"description,omitempty"`
	Version     int              `json:"version"`
	Enabled     bool             `json:"enabled"`
	Inputs      []workflow.Input `json:"inputs"`
	StepCount   int              `json:"step_count"`
	CreatedAt   time.Time        `json:"created_at"`
	UpdatedAt   time.Time        `json:"updated_at"`
}

func viewOf(r WorkflowRecord) workflowView {
	return workflowView{Definition: r.Definition, Enabled: r.Enabled, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
}

func summaryOf(r WorkflowRecord) WorkflowSummary {
	in := r.Definition.Inputs
	if in == nil {
		in = []workflow.Input{}
	}
	return WorkflowSummary{ID: r.Definition.ID, Name: r.Definition.Name, Description: r.Definition.Description,
		Version: r.Definition.Version, Enabled: r.Enabled, Inputs: in, StepCount: len(r.Definition.Steps),
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
}

func etag(version int) string { return `"` + strconv.Itoa(version) + `"` }

func writeWorkflow(w http.ResponseWriter, status int, rec WorkflowRecord) {
	w.Header().Set("ETag", etag(rec.Definition.Version))
	restx.WriteJSON(w, status, viewOf(rec))
}

// ifMatch enforces If-Match against the current version (412 on mismatch).
func ifMatch(w http.ResponseWriter, r *http.Request, version int) bool {
	im := strings.TrimSpace(r.Header.Get("If-Match"))
	if im == "" || im == "*" || im == etag(version) || im == strconv.Itoa(version) {
		return true
	}
	restx.WriteJSON(w, http.StatusPreconditionFailed, map[string]*contracts.Error{"error": {
		Code: contracts.ErrConflict, Message: "workflow was modified",
		Details: map[string]any{"reason": "revision_mismatch", "current_revision": version}}})
	return false
}

func (h *Handler) listWorkflows(w http.ResponseWriter, r *http.Request) {
	if _, ok := restx.Allow(h.d.Authz, w, r, "workflow.list", "workflow"); !ok {
		return
	}
	if !checkQuery(w, r, "limit", "cursor", "q") {
		return
	}
	q, ok := restx.ParsePage(w, r)
	if !ok {
		return
	}
	recs, err := h.d.Workflows.List(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	text := strings.ToLower(r.URL.Query().Get("q"))
	items := make([]workflowListItem, 0, len(recs))
	for _, rec := range recs {
		if text != "" && !strings.Contains(strings.ToLower(rec.Definition.Name+" "+rec.Definition.Description), text) {
			continue
		}
		items = append(items, workflowListItem{workflowView: viewOf(rec), StepCount: len(rec.Definition.Steps)})
	}
	restx.WriteJSON(w, http.StatusOK, restx.Paginate(items, func(s workflowListItem) string { return s.Definition.ID }, q))
}

// prepare normalizes and validates an input definition for id.
func prepareDefinition(in *workflowInput, id string, version int) (*workflow.Definition, error) {
	def := in.Definition
	if def.ID != "" && id != "" && def.ID != id {
		return nil, restx.InvalidField("id", "does not match the path")
	}
	if id != "" {
		def.ID = id
	}
	if slices.Contains(reservedWorkflowIDs, def.ID) {
		return nil, restx.InvalidField("id", "\""+def.ID+"\" is reserved")
	}
	def.Version = version
	if err := def.Validate(); err != nil {
		return nil, apiErr(err)
	}
	return &def, nil
}

func (h *Handler) createWorkflow(w http.ResponseWriter, r *http.Request) {
	if _, ok := restx.Allow(h.d.Authz, w, r, "workflow.create", "workflow"); !ok {
		return
	}
	var in workflowInput
	if !restx.Decode(w, r, &in, false) {
		return
	}
	id := in.Definition.ID
	if id == "" {
		id = newDocID("wf-")
	}
	def, err := prepareDefinition(&in, id, 1)
	if err != nil {
		writeErr(w, err)
		return
	}
	rec, err := h.d.Workflows.Create(r.Context(), def, in.Enabled == nil || *in.Enabled)
	if err != nil {
		writeErr(w, err)
		return
	}
	w.Header().Set("Location", "/api/v1/workflows/"+def.ID)
	writeWorkflow(w, http.StatusCreated, rec)
}

func (h *Handler) loadWorkflow(w http.ResponseWriter, r *http.Request, action string) (WorkflowRecord, bool) {
	id := r.PathValue("id")
	if _, ok := restx.Allow(h.d.Authz, w, r, action, "workflow:"+id); !ok {
		return WorkflowRecord{}, false
	}
	rec, err := h.d.Workflows.Get(r.Context(), id)
	if err != nil {
		writeErr(w, notFoundAs(err, "workflow", id))
		return WorkflowRecord{}, false
	}
	return rec, true
}

// notFoundAs rewrites DB not-found errors to the REST resource shape.
func notFoundAs(err error, resource, id string) error {
	if ce := restx.AsError(err); ce != nil && ce.Code == contracts.ErrNotFound {
		return restx.NotFound(resource, id)
	}
	return err
}

func (h *Handler) getWorkflow(w http.ResponseWriter, r *http.Request) {
	rec, ok := h.loadWorkflow(w, r, "workflow.get")
	if !ok {
		return
	}
	writeWorkflow(w, http.StatusOK, rec)
}

func (h *Handler) replaceWorkflow(w http.ResponseWriter, r *http.Request, old WorkflowRecord, in *workflowInput) {
	if !ifMatch(w, r, old.Definition.Version) {
		return
	}
	def, err := prepareDefinition(in, old.Definition.ID, old.Definition.Version+1)
	if err != nil {
		writeErr(w, err)
		return
	}
	enabled := old.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	rec, err := h.d.Workflows.Update(r.Context(), def, enabled)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeWorkflow(w, http.StatusOK, rec)
}

func (h *Handler) putWorkflow(w http.ResponseWriter, r *http.Request) {
	old, ok := h.loadWorkflow(w, r, "workflow.update")
	if !ok {
		return
	}
	var in workflowInput
	if !restx.Decode(w, r, &in, false) {
		return
	}
	h.replaceWorkflow(w, r, old, &in)
}

func (h *Handler) patchWorkflow(w http.ResponseWriter, r *http.Request) {
	old, ok := h.loadWorkflow(w, r, "workflow.update")
	if !ok {
		return
	}
	patch, ok := readPatch(w, r)
	if !ok {
		return
	}
	cur, err := json.Marshal(viewOf(old))
	if err != nil {
		writeErr(w, err)
		return
	}
	merged, err := mergePatch(cur, patch)
	if err != nil {
		writeErr(w, restx.Invalid("invalid patch: "+err.Error()))
		return
	}
	var in workflowInput
	if err := decodeStrict(merged, &in); err != nil {
		writeErr(w, err)
		return
	}
	h.replaceWorkflow(w, r, old, &in)
}

func (h *Handler) deleteWorkflow(w http.ResponseWriter, r *http.Request) {
	old, ok := h.loadWorkflow(w, r, "workflow.delete")
	if !ok {
		return
	}
	if !ifMatch(w, r, old.Definition.Version) {
		return
	}
	id := old.Definition.ID
	for _, sc := range h.d.Scheduler.List() {
		if sc.WorkflowID == id {
			writeErr(w, &contracts.Error{Code: contracts.ErrConflict, Message: "workflow is used by schedule " + sc.ID,
				Details: map[string]any{"reason": "in_use", "schedule_id": sc.ID}})
			return
		}
	}
	if err := h.d.Workflows.Delete(r.Context(), id); err != nil {
		writeErr(w, notFoundAs(err, "workflow", id))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ValidationResult is the body of the validate endpoints.
type ValidationResult struct {
	Valid    bool              `json:"valid"`
	Problems []string          `json:"problems"` // editor format
	Errors   []ValidationIssue `json:"errors"`   // docs/06 format
}

// ValidationIssue is one validation problem.
type ValidationIssue struct {
	Message string `json:"message"`
}

func validationOf(def *workflow.Definition) ValidationResult {
	res := ValidationResult{Valid: true, Problems: []string{}, Errors: []ValidationIssue{}}
	if err := def.Validate(); err != nil {
		res.Valid = false
		if ve, ok := err.(*workflow.ValidationError); ok {
			res.Problems = append(res.Problems, ve.Problems...)
		} else {
			res.Problems = append(res.Problems, err.Error())
		}
		for _, p := range res.Problems {
			res.Errors = append(res.Errors, ValidationIssue{Message: p})
		}
	}
	return res
}

func (h *Handler) validateWorkflowBody(w http.ResponseWriter, r *http.Request) {
	if _, ok := restx.Allow(h.d.Authz, w, r, "workflow.validate", "workflow"); !ok {
		return
	}
	var in workflowInput
	if !restx.Decode(w, r, &in, false) {
		return
	}
	restx.WriteJSON(w, http.StatusOK, validationOf(&in.Definition))
}

func (h *Handler) validateWorkflow(w http.ResponseWriter, r *http.Request) {
	rec, ok := h.loadWorkflow(w, r, "workflow.validate")
	if !ok {
		return
	}
	var body struct {
		Definition *workflowInput `json:"definition"`
	}
	if !restx.Decode(w, r, &body, true) {
		return
	}
	def := rec.Definition
	if body.Definition != nil {
		d := body.Definition.Definition
		d.ID = rec.Definition.ID
		def = &d
	}
	restx.WriteJSON(w, http.StatusOK, validationOf(def))
}

type runBody struct {
	Inputs map[string]any `json:"inputs"`
	DryRun bool           `json:"dry_run,omitempty"`
}

func (h *Handler) dryRunWorkflow(w http.ResponseWriter, r *http.Request) {
	rec, ok := h.loadWorkflow(w, r, "workflow.dry_run")
	if !ok {
		return
	}
	var body runBody
	if !restx.Decode(w, r, &body, true) {
		return
	}
	h.writeDryRun(w, r.Context(), rec, body.Inputs)
}

func (h *Handler) writeDryRun(w http.ResponseWriter, ctx context.Context, rec WorkflowRecord, inputs map[string]any) {
	imp, err := h.dryRun(ctx, rec, inputs)
	if err != nil {
		writeErr(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, map[string]any{"dry_run": true, "workflow_id": rec.Definition.ID, "impact": imp})
}

func (h *Handler) dryRun(ctx context.Context, rec WorkflowRecord, inputs map[string]any) (*workflow.Impact, error) {
	return h.dryRunDef(ctx, rec.Definition, inputs)
}

// dryRunDef previews def (side-effect free); bare secret references are
// accepted because nothing is resolved or sent.
func (h *Handler) dryRunDef(ctx context.Context, def *workflow.Definition, inputs map[string]any) (*workflow.Impact, error) {
	in, err := unwrapSecrets(def, inputs, anyString)
	if err != nil {
		return nil, err
	}
	imp, err := h.d.Engine.DryRun(ctx, def, in)
	return imp, apiErr(err)
}

// dryRunDefinition previews an unsaved definition: {definition, inputs}
// → Impact.
func (h *Handler) dryRunDefinition(w http.ResponseWriter, r *http.Request) {
	if _, ok := restx.Allow(h.d.Authz, w, r, "workflow.dry_run", "workflow"); !ok {
		return
	}
	var body struct {
		Definition *workflowInput `json:"definition"`
		Inputs     map[string]any `json:"inputs"`
	}
	if !restx.Decode(w, r, &body, false) {
		return
	}
	if body.Definition == nil {
		writeErr(w, restx.InvalidField("definition", "required"))
		return
	}
	imp, err := h.dryRunDef(r.Context(), &body.Definition.Definition, body.Inputs)
	if err != nil {
		writeErr(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, imp)
}

// RunAccepted is the 202 body of a started run: the queued Run plus
// run_id/state/links.
type RunAccepted struct {
	*workflow.Run
	RunID string             `json:"run_id"`
	State workflow.RunStatus `json:"state"`
	Links map[string]string  `json:"links"`
}

func runLinks(id string) map[string]string {
	return map[string]string{"self": "/api/v1/runs/" + id, "cancel": "/api/v1/runs/" + id + "/cancel"}
}

// startRun validates enablement and inputs and starts a run.
func (h *Handler) startRun(ctx context.Context, rec WorkflowRecord, inputs map[string]any, p contracts.Principal, kind string) (*workflow.Run, error) {
	if !rec.Enabled {
		return nil, &contracts.Error{Code: contracts.ErrConflict, Message: "workflow is disabled", Details: map[string]any{"reason": "disabled"}}
	}
	in, err := unwrapSecrets(rec.Definition, inputs, h.bareSecret(ctx))
	if err != nil {
		return nil, err
	}
	run, err := h.d.Engine.Start(ctx, rec.Definition, in, workflow.Trigger{Type: kind, Principal: p})
	return run, apiErr(err)
}

func triggerKind(p contracts.Principal) string {
	switch p.Source {
	case contracts.SourceWeb:
		return "manual"
	case contracts.SourceMCP:
		return "mcp"
	default:
		return "rest"
	}
}

func (h *Handler) runWorkflow(w http.ResponseWriter, r *http.Request) {
	rec, ok := h.loadWorkflow(w, r, "workflow.run")
	if !ok {
		return
	}
	var body runBody
	if !restx.Decode(w, r, &body, true) {
		return
	}
	if body.DryRun || r.Header.Get(HeaderDryRun) == "1" {
		h.writeDryRun(w, r.Context(), rec, body.Inputs)
		return
	}
	p := restx.Principal(r)
	run, err := h.startRun(r.Context(), rec, body.Inputs, p, triggerKind(p))
	if err != nil {
		writeErr(w, err)
		return
	}
	w.Header().Set("Location", "/api/v1/runs/"+run.ID)
	restx.WriteJSON(w, http.StatusAccepted, RunAccepted{Run: run, RunID: run.ID, State: run.Status, Links: runLinks(run.ID)})
}

func (h *Handler) workflowNodes(w http.ResponseWriter, r *http.Request) {
	if _, ok := restx.Allow(h.d.Authz, w, r, "workflow.nodes", "workflow"); !ok {
		return
	}
	restx.WriteJSON(w, http.StatusOK, map[string]any{"items": workflow.Catalog()})
}

func (h *Handler) workflowSchema(w http.ResponseWriter, r *http.Request) {
	if _, ok := restx.Allow(h.d.Authz, w, r, "workflow.schema", "workflow"); !ok {
		return
	}
	w.Header().Set("Content-Type", "application/schema+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(workflow.Schema())
}
