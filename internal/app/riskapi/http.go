package riskapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/redact"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Response wrappers carrying the non-fatal broker warning (risk rules and
// approvals use ruleView / approvalView in web.go).
type windowResp struct {
	Window
	Warning string `json:"warning,omitempty"`
}

type redactionResp struct {
	RedactionRule
	Warning string `json:"warning,omitempty"`
}

type warningResp struct {
	Warning string `json:"warning,omitempty"`
}

// Register mounts the REST routes (docs/06-rest-api.md §5.7).
func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/risk-rules", s.listRules)
	mux.HandleFunc("POST /api/v1/risk-rules", s.createRule)
	mux.HandleFunc("POST /api/v1/risk-rules/evaluate", s.evaluate)
	mux.HandleFunc("GET /api/v1/risk-rules/{id}", s.getRule)
	mux.HandleFunc("PUT /api/v1/risk-rules/{id}", s.putRule)
	mux.HandleFunc("PATCH /api/v1/risk-rules/{id}", s.patchRule)
	mux.HandleFunc("DELETE /api/v1/risk-rules/{id}", s.deleteRule)

	mux.HandleFunc("GET /api/v1/redaction-rules", s.listRedaction)
	mux.HandleFunc("POST /api/v1/redaction-rules", s.createRedaction)
	mux.HandleFunc("POST /api/v1/redaction-rules/test", s.testRedaction)
	mux.HandleFunc("GET /api/v1/redaction-rules/{id}", s.getRedaction)
	mux.HandleFunc("PUT /api/v1/redaction-rules/{id}", s.putRedaction)
	mux.HandleFunc("PATCH /api/v1/redaction-rules/{id}", s.patchRedaction)
	mux.HandleFunc("DELETE /api/v1/redaction-rules/{id}", s.deleteRedaction)

	mux.HandleFunc("GET /api/v1/maintenance-windows", s.listWindows)
	mux.HandleFunc("POST /api/v1/maintenance-windows", s.createWindow)
	mux.HandleFunc("GET /api/v1/maintenance-windows/active", s.activeWindows)
	mux.HandleFunc("GET /api/v1/maintenance-windows/{id}", s.getWindow)
	mux.HandleFunc("PUT /api/v1/maintenance-windows/{id}", s.putWindow)
	mux.HandleFunc("PATCH /api/v1/maintenance-windows/{id}", s.patchWindow)
	mux.HandleFunc("DELETE /api/v1/maintenance-windows/{id}", s.deleteWindow)

	mux.HandleFunc("GET /api/v1/approvals", s.listApprovals)
	mux.HandleFunc("GET /api/v1/approvals/stream", s.streamApprovals)
	mux.HandleFunc("GET /api/v1/approvals/pending-count", s.pendingCount)
	mux.HandleFunc("GET /api/v1/approvals/{id}", s.getApproval)
	mux.HandleFunc("POST /api/v1/approvals/{id}/approve", s.approve)
	mux.HandleFunc("POST /api/v1/approvals/{id}/deny", s.deny)
}

func (s *Service) allow(w http.ResponseWriter, r *http.Request, action, resource string) (contracts.Principal, bool) {
	return restx.Allow(s.d.Authz, w, r, action, resource)
}

func page[T any](w http.ResponseWriter, r *http.Request, items []T, key func(T) string) {
	q, ok := restx.ParsePage(w, r)
	if !ok {
		return
	}
	restx.WriteJSON(w, http.StatusOK, restx.Paginate(items, key, q))
}

// pageAll is page for the in-memory policy sets (bounded by MaxRows): without
// ?limit it returns up to restx.MaxPageSize items, so clients reading only
// the first page (the web UI) see every rule.
func pageAll[T any](w http.ResponseWriter, r *http.Request, items []T, key func(T) string) {
	q, ok := restx.ParsePage(w, r)
	if !ok {
		return
	}
	if r.URL.Query().Get("limit") == "" {
		q.Limit = restx.MaxPageSize
	}
	restx.WriteJSON(w, http.StatusOK, restx.Paginate(items, key, q))
}

// mergePatch applies an RFC 7396 merge patch to cur and strictly decodes the
// result into dst. It returns the top-level keys of the patch.
func mergePatch(w http.ResponseWriter, r *http.Request, cur any, dst any) (map[string]any, bool) {
	var patch map[string]any
	if !restx.Decode(w, r, &patch, false) {
		return nil, false
	}
	b, _ := json.Marshal(cur)
	var doc map[string]any
	_ = json.Unmarshal(b, &doc)
	merged := applyMerge(doc, patch)
	b, _ = json.Marshal(merged)
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		restx.WriteError(w, restx.Invalid("patch: "+err.Error()))
		return nil, false
	}
	return patch, true
}

func applyMerge(doc map[string]any, patch map[string]any) map[string]any {
	if doc == nil {
		doc = map[string]any{}
	}
	for k, v := range patch {
		if v == nil {
			delete(doc, k)
			continue
		}
		if pm, ok := v.(map[string]any); ok {
			dm, _ := doc[k].(map[string]any)
			doc[k] = applyMerge(dm, pm)
			continue
		}
		doc[k] = v
	}
	return doc
}

// ---- risk rules ----

func (s *Service) listRules(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, "risk_rules.list", ""); !ok {
		return
	}
	rules := s.Rules()
	if o := r.URL.Query().Get("origin"); o != "" {
		out := rules[:0]
		for _, x := range rules {
			if x.Origin == o {
				out = append(out, x)
			}
		}
		rules = out
	}
	pageAll(w, r, viewRules(rules), func(x ruleView) string { return x.ID })
}

func (s *Service) getRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.allow(w, r, "risk_rules.get", id); !ok {
		return
	}
	rule, err := s.Rule(id)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, viewRule(rule, ""))
}

func (s *Service) createRule(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, "risk_rules.create", ""); !ok {
		return
	}
	in := ruleInput{}
	in.Enabled = true
	if !restx.Decode(w, r, &in, false) {
		return
	}
	out, warn, err := s.CreateRule(r.Context(), in.RiskRule)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusCreated, viewRule(out, warn))
}

func (s *Service) putRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.allow(w, r, "risk_rules.update", id); !ok {
		return
	}
	var in ruleInput
	if !restx.Decode(w, r, &in, false) {
		return
	}
	in.ID = id
	s.finishRuleUpdate(w, r, id, in.RiskRule)
}

func (s *Service) finishRuleUpdate(w http.ResponseWriter, r *http.Request, id string, in RiskRule) {
	out, warn, err := s.UpdateRule(r.Context(), id, in)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, viewRule(out, warn))
}

func (s *Service) patchRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.allow(w, r, "risk_rules.update", id); !ok {
		return
	}
	cur, err := s.Rule(id)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	var in ruleInput
	keys, ok := mergePatch(w, r, cur, &in)
	if !ok {
		return
	}
	// The web UI marks action rules by the "action:" pattern prefix only:
	// a new pattern without it (and no explicit kind) is a line rule.
	if _, hasPat := keys["pattern"]; hasPat {
		if _, hasKind := keys["kind"]; !hasKind && !strings.HasPrefix(in.Pattern, risk.ActionPrefix) {
			in.Kind = risk.MatchLine
		}
	}
	if cur.Origin != OriginUser {
		for k := range keys {
			if k != "enabled" && k != "action" && !viewOnlyRuleKeys[k] {
				restx.WriteError(w, restx.InvalidField(k, cur.Origin+" rules: only enabled and action are patchable"))
				return
			}
		}
	}
	in.ID = id
	s.finishRuleUpdate(w, r, id, in.RiskRule)
}

func (s *Service) deleteRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.allow(w, r, "risk_rules.delete", id); !ok {
		return
	}
	warn, err := s.DeleteRule(r.Context(), id)
	writeDeleted(w, warn, err)
}

func writeDeleted(w http.ResponseWriter, warn string, err error) {
	switch {
	case err != nil:
		restx.WriteError(w, err)
	case warn != "":
		restx.WriteJSON(w, http.StatusOK, warningResp{warn})
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Service) evaluate(w http.ResponseWriter, r *http.Request) {
	p, ok := s.allow(w, r, "risk_rules.evaluate", "")
	if !ok {
		return
	}
	var in EvalRequest
	if !restx.Decode(w, r, &in, false) {
		return
	}
	res, err := s.Evaluate(r.Context(), in, p)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, res)
}

// ---- redaction rules ----

func (s *Service) listRedaction(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, "redaction_rules.list", ""); !ok {
		return
	}
	pageAll(w, r, s.RedactionRules(), func(x RedactionRule) string { return x.ID })
}

func (s *Service) getRedaction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.allow(w, r, "redaction_rules.get", id); !ok {
		return
	}
	out, err := s.GetRedaction(id)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, out)
}

func (s *Service) createRedaction(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, "redaction_rules.create", ""); !ok {
		return
	}
	in := RedactionRule{}
	in.Enabled = true
	if !restx.Decode(w, r, &in, false) {
		return
	}
	out, warn, err := s.CreateRedaction(r.Context(), in)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusCreated, redactionResp{out, warn})
}

func (s *Service) putRedaction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.allow(w, r, "redaction_rules.update", id); !ok {
		return
	}
	var in RedactionRule
	if !restx.Decode(w, r, &in, false) {
		return
	}
	s.finishRedaction(w, r, id, in)
}

func (s *Service) finishRedaction(w http.ResponseWriter, r *http.Request, id string, in RedactionRule) {
	out, warn, err := s.UpdateRedaction(r.Context(), id, in)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, redactionResp{out, warn})
}

func (s *Service) patchRedaction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.allow(w, r, "redaction_rules.update", id); !ok {
		return
	}
	cur, err := s.GetRedaction(id)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	var in RedactionRule
	if _, ok := mergePatch(w, r, cur, &in); !ok {
		return
	}
	s.finishRedaction(w, r, id, in)
}

func (s *Service) deleteRedaction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.allow(w, r, "redaction_rules.delete", id); !ok {
		return
	}
	warn, err := s.DeleteRedaction(r.Context(), id)
	writeDeleted(w, warn, err)
}

// redactTestReq is POST /redaction-rules/test. Rules are optional unsaved
// rules tested together with the saved set.
type redactTestReq struct {
	Text    string          `json:"text"`
	Vendor  string          `json:"vendor,omitempty"`
	Profile string          `json:"profile,omitempty"`
	Rules   []RedactionRule `json:"rules,omitempty"`
}

// redactTestResp: text and redacted both carry the masked text; count is
// the number of masks inserted.
type redactTestResp struct {
	Text     string `json:"text"`
	Redacted string `json:"redacted"`
	Changed  bool   `json:"changed"`
	Count    int    `json:"count"`
}

func (s *Service) testRedaction(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, "redaction_rules.test", ""); !ok {
		return
	}
	var in redactTestReq
	if !restx.Decode(w, r, &in, false) {
		return
	}
	if len(in.Text) > maxEvalText {
		restx.WriteError(w, restx.InvalidField("text", "too long"))
		return
	}
	out, n, err := s.RedactTest(in.Text, redact.Target{Vendor: in.Vendor, Profile: in.Profile}, in.Rules)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, redactTestResp{Text: out, Redacted: out, Changed: out != in.Text, Count: n})
}

// ---- maintenance windows ----

func (s *Service) listWindows(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, "maintenance_windows.list", ""); !ok {
		return
	}
	pageAll(w, r, s.Windows(), func(x Window) string { return x.ID })
}

func (s *Service) activeWindows(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, "maintenance_windows.list", "active"); !ok {
		return
	}
	pageAll(w, r, s.ActiveWindows(), func(x Window) string { return x.ID })
}

func (s *Service) getWindow(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.allow(w, r, "maintenance_windows.get", id); !ok {
		return
	}
	out, err := s.GetWindow(id)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, out)
}

func (s *Service) createWindow(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, "maintenance_windows.create", ""); !ok {
		return
	}
	in := Window{Enabled: true}
	if !restx.Decode(w, r, &in, false) {
		return
	}
	out, warn, err := s.CreateWindow(r.Context(), in)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusCreated, windowResp{out, warn})
}

func (s *Service) putWindow(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.allow(w, r, "maintenance_windows.update", id); !ok {
		return
	}
	var in Window
	if !restx.Decode(w, r, &in, false) {
		return
	}
	s.finishWindow(w, r, id, in)
}

func (s *Service) finishWindow(w http.ResponseWriter, r *http.Request, id string, in Window) {
	out, warn, err := s.UpdateWindow(r.Context(), id, in)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, windowResp{out, warn})
}

func (s *Service) patchWindow(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.allow(w, r, "maintenance_windows.update", id); !ok {
		return
	}
	cur, err := s.GetWindow(id)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	var in Window
	if _, ok := mergePatch(w, r, cur, &in); !ok {
		return
	}
	s.finishWindow(w, r, id, in)
}

func (s *Service) deleteWindow(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.allow(w, r, "maintenance_windows.delete", id); !ok {
		return
	}
	warn, err := s.DeleteWindow(r.Context(), id)
	writeDeleted(w, warn, err)
}

// ---- approvals ----

func (s *Service) listApprovals(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, "approvals.list", ""); !ok {
		return
	}
	q := r.URL.Query()
	f := risk.ListFilter{State: contracts.ApprovalState(q.Get("state")), Source: contracts.Source(q.Get("source")), SessionID: q.Get("session_id")}
	switch f.State {
	case "", contracts.ApprovalPending, contracts.ApprovalApproved, contracts.ApprovalDenied, contracts.ApprovalExpired:
	default:
		restx.WriteError(w, restx.InvalidField("state", "unknown state"))
		return
	}
	order := q.Get("order")
	if order != "" && order != "asc" && order != "desc" {
		restx.WriteError(w, restx.InvalidField("order", "must be asc or desc"))
		return
	}
	as, err := s.ListApprovals(r.Context(), f, q.Get("device_id"))
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	vs := s.viewApprovals(as)
	if order == "asc" {
		page(w, r, vs, func(a approvalView) string { return a.ID })
		return
	}
	// Default newest first, so a client reading one page (the web UI asks
	// for 200 of up to MaxPending+MaxHistory) sees the latest approvals.
	slices.Reverse(vs)
	page(w, r, vs, func(a approvalView) string { return descKey(a.ID) })
}

// descKey maps an id to a key whose ascending order is the id's descending
// order (ids of equal length), for cursor pagination of newest-first lists.
func descKey(id string) string {
	b := []byte(id)
	for i, c := range b {
		b[i] = 0xff - c
	}
	return string(b)
}

func (s *Service) getApproval(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.allow(w, r, "approvals.get", id); !ok {
		return
	}
	a, err := s.store.Get(r.Context(), id)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, viewApproval(a, s.ruleName(a.RuleID), ""))
}

type decideReq struct {
	Comment string `json:"comment,omitempty"`
	// Confirm is the typed confirmation phrase, required to approve an
	// approval whose context has critical=true (context.confirm_phrase).
	Confirm string `json:"confirm,omitempty"`
}

func (s *Service) approve(w http.ResponseWriter, r *http.Request) { s.decide(w, r, true) }
func (s *Service) deny(w http.ResponseWriter, r *http.Request)    { s.decide(w, r, false) }

func (s *Service) decide(w http.ResponseWriter, r *http.Request, approve bool) {
	id := r.PathValue("id")
	verb := "approvals.deny"
	if approve {
		verb = "approvals.approve"
	}
	p, ok := s.allow(w, r, verb, id)
	if !ok {
		return
	}
	var in decideReq
	if !restx.Decode(w, r, &in, true) {
		return
	}
	a, warn, err := s.DecideWith(r.Context(), id, approve, p, DecideOptions{Comment: in.Comment, Confirm: in.Confirm})
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, viewApproval(a, s.ruleName(a.RuleID), warn))
}

func (s *Service) keepalive() time.Duration {
	if s.d.StreamKeepalive > 0 {
		return s.d.StreamKeepalive
	}
	return 15 * time.Second
}

// streamApprovals is GET /approvals/stream (SSE). Events: "approval" with
// the contracts.Approval JSON on creation and decision; ": keepalive"
// comments; "overflow" (then close) when the client falls 256 events behind.
func (s *Service) streamApprovals(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, "approvals.stream", ""); !ok {
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		restx.WriteError(w, contracts.Errf(contracts.ErrUnavailable, "streaming not supported"))
		return
	}
	sub := s.hub.subscribe()
	if sub == nil {
		restx.WriteError(w, contracts.Errf(contracts.ErrResourceLimit, "too many approval streams"))
		return
	}
	defer s.hub.unsubscribe(sub)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, ": connected\n\n")
	fl.Flush()
	t := time.NewTicker(s.keepalive())
	defer t.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case a := <-sub.ch:
			b, _ := json.Marshal(viewApproval(a, s.ruleName(a.RuleID), ""))
			if _, err := fmt.Fprintf(w, "event: approval\nid: %s\ndata: %s\n\n", a.ID, b); err != nil {
				return
			}
			fl.Flush()
		case <-sub.overflow:
			// Deliver what is queued, then signal overflow.
		drain:
			for {
				select {
				case a := <-sub.ch:
					b, _ := json.Marshal(viewApproval(a, s.ruleName(a.RuleID), ""))
					fmt.Fprintf(w, "event: approval\nid: %s\ndata: %s\n\n", a.ID, b)
				default:
					break drain
				}
			}
			fmt.Fprint(w, "event: overflow\ndata: {}\n\n")
			fl.Flush()
			return
		case <-t.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			fl.Flush()
		}
	}
}

const maxCountWait = 60 * time.Second

type countResp struct {
	Count int `json:"count"`
}

// pendingCount is GET /approvals/pending-count?wait=30s&since_count=N: it
// returns at once without wait (or when the count differs from
// since_count), else when the count changes or wait (≤ 60 s) elapses.
func (s *Service) pendingCount(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, "approvals.count", ""); !ok {
		return
	}
	q := r.URL.Query()
	var wait time.Duration
	if v := q.Get("wait"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			restx.WriteError(w, restx.InvalidField("wait", "must be a duration such as 30s"))
			return
		}
		wait = min(d, maxCountWait)
	}
	since := -1
	if v := q.Get("since_count"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			restx.WriteError(w, restx.InvalidField("since_count", "must be a non-negative integer"))
			return
		}
		since = n
	}
	ctx := r.Context()
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	poll := time.NewTicker(time.Second)
	defer poll.Stop()
	for {
		ch := s.hub.wait()
		n, err := s.PendingCount(ctx)
		if err != nil {
			restx.WriteError(w, err)
			return
		}
		if wait == 0 || (since >= 0 && n != since) || since < 0 {
			restx.WriteJSON(w, http.StatusOK, countResp{n})
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-deadline.C:
			restx.WriteJSON(w, http.StatusOK, countResp{n})
			return
		case <-ch:
		case <-poll.C:
		}
	}
}
