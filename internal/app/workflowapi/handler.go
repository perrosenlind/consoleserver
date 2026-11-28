// Package workflowapi is the REST and MCP surface for workflows, runs,
// macros and schedules (docs/06-rest-api.md §5.5, docs/07-mcp.md §4.4),
// plus their DB-backed stores (NewStores).
//
// Routes (all under /api/v1, JSON, errors as {"error": contracts.Error}):
//
//	GET    /workflows                     list (summaries; ?limit=&cursor=)
//	POST   /workflows                     create (body = definition + enabled) → 201
//	POST   /workflows/validate            validate a definition → {valid, errors}
//	GET    /workflows/schema              JSON Schema of definitions
//	GET    /workflows/{id}                get (id or name:<name>; ETag = version)
//	PUT    /workflows/{id}                replace (If-Match honoured)
//	PATCH  /workflows/{id}                JSON merge patch (If-Match honoured)
//	DELETE /workflows/{id}                delete (409 while schedules reference it) → 204
//	POST   /workflows/{id}/validate       validate stored or {definition} → {valid, errors}
//	POST   /workflows/{id}/dry-run        {inputs} → {impact}
//	POST   /workflows/{id}/run            {inputs, dry_run?} → 202 {run_id,...}; X-CSD-Dry-Run: 1 = dry run
//	GET    /workflow-nodes                node catalog
//	GET    /runs                          ?workflow_id=&state=&limit=&cursor= (newest first)
//	GET    /runs/{id}                     full run state
//	POST   /runs/{id}/cancel              → 202
//	GET    /macros                        list
//	POST   /macros                        create → 201
//	GET    /macros/{id}                   get
//	PUT    /macros/{id}                   replace
//	PATCH  /macros/{id}                   JSON merge patch
//	DELETE /macros/{id}                   → 204
//	POST   /macros/{id}/run               {session_id|session_ids, vars, dry_run?} → 202 {run_id} | 200 {impact}
//	GET    /macro-runs                    list retained macro runs (newest first)
//	GET    /macro-runs/{id}               macro run with per-session results
//	POST   /macro-runs/{id}/cancel        → 202
//	GET    /schedules                     list
//	POST   /schedules                     create → 201
//	POST   /schedules/preview             {schedule spec, count?} → {items: [fire times]}
//	GET    /schedules/{id}                get
//	PUT    /schedules/{id}                replace
//	PATCH  /schedules/{id}                JSON merge patch ({enabled:false} disables)
//	DELETE /schedules/{id}                → 204
//	POST   /schedules/{id}/enable         → schedule
//	POST   /schedules/{id}/disable        → schedule
//	GET    /schedules/{id}/next?count=5   upcoming fire times (count 1..100)
//
// Every handler calls restx.Allow with action "<resource>.<verb>" (workflow.*,
// run.*, macro.*, schedule.*). Secret-typed workflow inputs accept only
// {"secret_id": "..."}; literals are rejected with invalid_argument.
package workflowapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/macro"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/app/schedule"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/app/workflow/clock"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// Defaults for macro run tracking (Raspberry Pi 3 budget).
const (
	DefaultMaxConcurrentMacroRuns = 4
	DefaultMaxRetainedMacroRuns   = 100
	MaxMacroTargets               = 32
	maxMacroResultText            = 64 << 10 // retained transcript text per target
	maxWaitMS                     = 60000
)

// Deps are the handler's collaborators. The integrator builds the Engine
// (with Store: Stores.Runs, Definitions: Stores.Workflows, Macros:
// Stores.Macros) and the Scheduler (Store: Stores.Schedules, Trigger:
// NewScheduleTrigger(...)).
type Deps struct {
	Engine      *workflow.Engine       // required
	Workflows   *WorkflowStore         // required
	Macros      *MacroStore            // required
	MacroRunner *macro.Runner          // required
	Scheduler   *schedule.Scheduler    // required
	Authz       authz.Authorizer       // nil = allow all
	Logger      *slog.Logger           // default slog.Default()
	Clock       clock.Clock            // default real clock (schedule previews)
	Risk        workflow.RiskEvaluator // optional: risk classification in macro dry runs
	// Runs, when set (normally Stores.Runs, the engine's RunStore), serves
	// GET /runs with keyset paging in the database instead of decoding up
	// to workflow.DefaultMaxRuns runs through Engine.List.
	Runs *RunStore
	// SessionVendor optionally returns the vendor of the device behind a
	// session so vendor-specific macros refuse foreign devices.
	SessionVendor func(ctx context.Context, sessionID string) string
	// MaxConcurrentMacroRuns (default 4) and MaxRetainedMacroRuns
	// (default 100) bound the asynchronous macro run tracker.
	MaxConcurrentMacroRuns int
	MaxRetainedMacroRuns   int
}

// Handler serves the workflow/macro/schedule REST API and MCP tools.
type Handler struct {
	d      Deps
	log    *slog.Logger
	clk    clock.Clock
	macros *macroRuns
}

// New validates d and returns a handler. Call Close on shutdown to cancel
// in-flight macro runs.
func New(d Deps) (*Handler, error) {
	switch {
	case d.Engine == nil:
		return nil, errors.New("workflowapi: Engine required")
	case d.Workflows == nil:
		return nil, errors.New("workflowapi: Workflows store required")
	case d.Macros == nil:
		return nil, errors.New("workflowapi: Macros store required")
	case d.MacroRunner == nil:
		return nil, errors.New("workflowapi: MacroRunner required")
	case d.Scheduler == nil:
		return nil, errors.New("workflowapi: Scheduler required")
	}
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.MaxConcurrentMacroRuns <= 0 {
		d.MaxConcurrentMacroRuns = DefaultMaxConcurrentMacroRuns
	}
	if d.MaxRetainedMacroRuns <= 0 {
		d.MaxRetainedMacroRuns = DefaultMaxRetainedMacroRuns
	}
	h := &Handler{d: d, log: d.Logger, clk: clock.Or(d.Clock)}
	h.macros = newMacroRuns(d.MaxConcurrentMacroRuns, d.MaxRetainedMacroRuns, h.clk)
	return h, nil
}

// Close cancels in-flight macro runs and waits for them.
func (h *Handler) Close() { h.macros.close() }

// Register mounts every route on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	const p = "/api/v1"
	routes := []struct {
		pattern string
		fn      http.HandlerFunc
	}{
		{"GET " + p + "/workflows", h.listWorkflows},
		{"POST " + p + "/workflows", h.createWorkflow},
		{"POST " + p + "/workflows/validate", h.validateWorkflowBody},
		{"GET " + p + "/workflows/schema", h.workflowSchema},
		{"GET " + p + "/workflows/{id}", h.getWorkflow},
		{"PUT " + p + "/workflows/{id}", h.putWorkflow},
		{"PATCH " + p + "/workflows/{id}", h.patchWorkflow},
		{"DELETE " + p + "/workflows/{id}", h.deleteWorkflow},
		{"POST " + p + "/workflows/{id}/validate", h.validateWorkflow},
		{"POST " + p + "/workflows/{id}/dry-run", h.dryRunWorkflow},
		{"POST " + p + "/workflows/{id}/run", h.runWorkflow},
		{"GET " + p + "/workflow-nodes", h.workflowNodes},
		{"GET " + p + "/runs", h.listRuns},
		{"GET " + p + "/runs/{id}", h.getRun},
		{"POST " + p + "/runs/{id}/cancel", h.cancelRun},
		{"GET " + p + "/macros", h.listMacros},
		{"POST " + p + "/macros", h.createMacro},
		{"GET " + p + "/macros/{id}", h.getMacro},
		{"PUT " + p + "/macros/{id}", h.putMacro},
		{"PATCH " + p + "/macros/{id}", h.patchMacro},
		{"DELETE " + p + "/macros/{id}", h.deleteMacro},
		{"POST " + p + "/macros/{id}/run", h.runMacro},
		{"GET " + p + "/macro-runs", h.listMacroRuns},
		{"GET " + p + "/macro-runs/{id}", h.getMacroRun},
		{"POST " + p + "/macro-runs/{id}/cancel", h.cancelMacroRun},
		{"GET " + p + "/schedules", h.listSchedules},
		{"POST " + p + "/schedules", h.createSchedule},
		{"POST " + p + "/schedules/preview", h.previewSchedule},
		{"GET " + p + "/schedules/{id}", h.getSchedule},
		{"PUT " + p + "/schedules/{id}", h.putSchedule},
		{"PATCH " + p + "/schedules/{id}", h.patchSchedule},
		{"DELETE " + p + "/schedules/{id}", h.deleteSchedule},
		{"POST " + p + "/schedules/{id}/enable", h.enableSchedule},
		{"POST " + p + "/schedules/{id}/disable", h.disableSchedule},
		{"GET " + p + "/schedules/{id}/next", h.nextSchedule},
	}
	for _, rt := range routes {
		mux.HandleFunc(rt.pattern, rt.fn)
	}
}

// ---------------------------------------------------------------------------
// shared helpers

// apiErr maps package errors to *contracts.Error.
func apiErr(err error) error {
	var wv *workflow.ValidationError
	var mv *macro.ValidationError
	switch {
	case errors.As(err, &wv):
		return &contracts.Error{Code: contracts.ErrInvalid, Message: wv.Error(), Details: map[string]any{"problems": wv.Problems}}
	case errors.As(err, &mv):
		return &contracts.Error{Code: contracts.ErrInvalid, Message: mv.Error(), Details: map[string]any{"problems": mv.Problems}}
	case errors.Is(err, workflow.ErrClosed):
		return contracts.Errf(contracts.ErrUnavailable, "workflow engine stopped")
	}
	return err
}

func writeErr(w http.ResponseWriter, err error) { restx.WriteError(w, apiErr(err)) }

// checkQuery rejects unknown query parameters (docs/06 §2.5).
func checkQuery(w http.ResponseWriter, r *http.Request, allowed ...string) bool {
	for k := range r.URL.Query() {
		if !slices.Contains(allowed, k) {
			restx.WriteError(w, restx.InvalidField(k, "unknown query parameter"))
			return false
		}
	}
	return true
}

// mergePatch applies an RFC 7396 JSON merge patch to doc.
func mergePatch(doc, patch []byte) ([]byte, error) {
	var d, p any
	if err := json.Unmarshal(doc, &d); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(patch, &p); err != nil {
		return nil, err
	}
	return json.Marshal(mergeValue(d, p))
}

func mergeValue(doc, patch any) any {
	pm, ok := patch.(map[string]any)
	if !ok {
		return patch
	}
	dm, ok := doc.(map[string]any)
	if !ok {
		dm = map[string]any{}
	}
	for k, v := range pm {
		if v == nil {
			delete(dm, k)
			continue
		}
		dm[k] = mergeValue(dm[k], v)
	}
	return dm
}

// readPatch reads a merge-patch body (a JSON object) bounded by
// restx.DefaultMaxBody.
func readPatch(w http.ResponseWriter, r *http.Request) (json.RawMessage, bool) {
	var raw json.RawMessage
	if !restx.Decode(w, r, &raw, false) {
		return nil, false
	}
	if t := strings.TrimSpace(string(raw)); !strings.HasPrefix(t, "{") {
		restx.WriteError(w, restx.Invalid("patch body must be a JSON object"))
		return nil, false
	}
	return raw, true
}

// decodeStrict decodes b into dst rejecting unknown fields.
func decodeStrict(b []byte, dst any) error {
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return restx.Invalid("invalid JSON: " + err.Error())
	}
	return nil
}

// unwrapSecrets converts {"secret_id": "..."} values of secret-typed inputs
// to the plain references the engine expects and rejects literals.
func unwrapSecrets(def *workflow.Definition, inputs map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(inputs))
	for k, v := range inputs {
		out[k] = v
	}
	for _, in := range def.Inputs {
		if in.Type != workflow.InputSecret {
			continue
		}
		v, ok := out[in.Name]
		if !ok || v == nil {
			continue
		}
		m, isObj := v.(map[string]any)
		id, isStr := m["secret_id"].(string)
		if !isObj || !isStr || id == "" || len(m) != 1 {
			return nil, &contracts.Error{Code: contracts.ErrInvalid,
				Message: "input " + in.Name + ": secret inputs accept only {\"secret_id\": \"...\"}",
				Details: map[string]any{"field": "inputs." + in.Name, "reason": "secret_literal"}}
		}
		out[in.Name] = id
	}
	return out, nil
}

// waitMS clamps a wait in milliseconds to 0..60000.
func waitMS(ms int) time.Duration {
	return time.Duration(min(max(ms, 0), maxWaitMS)) * time.Millisecond
}

// paginateDesc pages items already sorted by key descending.
func paginateDesc[T any](items []T, key func(T) string, q restx.PageQuery) contracts.Page[T] {
	out := make([]T, 0, min(len(items), q.Limit))
	more := false
	for _, it := range items {
		if q.After != "" && key(it) >= q.After {
			continue
		}
		if len(out) == q.Limit {
			more = true
			break
		}
		out = append(out, it)
	}
	p := contracts.Page[T]{Items: out}
	if more && len(out) > 0 {
		p.NextCursor = restx.EncodeCursor(key(out[len(out)-1]))
	}
	return p
}

// timeKey is a sortable key: fixed-width UTC time (db.EncodeTime) plus id.
func timeKey(t time.Time, id string) string { return db.EncodeTime(t) + "|" + id }
