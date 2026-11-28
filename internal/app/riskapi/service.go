// Package riskapi is the csd-app service and REST/MCP surface for risk rules,
// redaction rules, maintenance windows and the approval queue (§21, §43–§45,
// docs/06-rest-api.md §5.7, docs/07-mcp.md §4.7).
//
// Rules, redaction rules and windows live in database document tables that
// the broker process also reads; after every change the Service rebuilds its
// own *risk.Engine and asks the broker to reload (PolicyReloader). Approvals
// live in the approvals table (DBStore).
package riskapi

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/redact"
	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// DefaultMaxRows bounds the rows loaded per policy table.
const DefaultMaxRows = 4096

// maxEvalText bounds POST /risk-rules/evaluate text.
const maxEvalText = 64 << 10

// Deps configures a Service.
type Deps struct {
	DB *db.DB // required
	// Approvals is the approval queue; nil = NewDBStore(DB, Store).
	Approvals risk.Store
	Store     StoreConfig // used when Approvals is nil

	VendorRules RuleSource // optional (vendor-profile rules)
	PluginRules RuleSource // optional (plugin risk_rules)
	// VendorRedaction supplies vendor default redaction rules (optional).
	VendorRedaction RedactionSource
	RedactOptions   redact.Options

	Reloader PolicyReloader   // optional
	Notifier ApprovalNotifier // optional
	Resolve  Resolver         // optional; nil = Target{Device: device_id}
	Authz    authz.Authorizer // nil = allow

	Default risk.Verdict     // verdict when no rule matches (zero = allow)
	Clock   func() time.Time // engine clock; default time.Now
	MaxRows int              // default DefaultMaxRows
	Logger  *slog.Logger

	// Stream tuning (zero = defaults).
	StreamKeepalive time.Duration // default 15s
	StreamQueue     int           // default 256
	MaxStreams      int           // default 64
}

// Service owns policy compilation, CRUD and approvals.
type Service struct {
	d      Deps
	log    *slog.Logger
	engine *risk.Engine
	store  risk.Store
	rules  ruleRepo
	redac  *db.DocRepo
	wins   *db.DocRepo
	hub    *hub
	unsubs []func()

	mu   sync.Mutex // serializes writes and rebuilds
	snap atomic.Pointer[snapshot]
	rs   atomic.Pointer[redact.RuleSet]
}

// sourceRow is a materialized vendor/plugin rule row in risk_rules.
type sourceRow struct {
	docID string
	rule  RiskRule
}

type matcher struct {
	r  RiskRule
	re *regexp.Regexp
}

type snapshot struct {
	user      []RiskRule           // origin user, by id
	source    []RiskRule           // effective source rules (overrides applied)
	rows      map[string]sourceRow // source rule id → materialized row
	defaults  map[string]RiskRule  // source rule id → source default (enabled, action)
	matchers  []matcher            // enabled rules, policy order
	windows   []Window
	redaction []RedactionRule
	compiled  []contracts.RedactionRule // DB + vendor rules compiled into rs (defaults excluded)
}

// New builds the service and compiles the initial policy.
func New(ctx context.Context, d Deps) (*Service, error) {
	if d.DB == nil {
		return nil, fmt.Errorf("riskapi: DB required")
	}
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.MaxRows <= 0 {
		d.MaxRows = DefaultMaxRows
	}
	s := &Service{d: d, log: d.Logger}
	var err error
	var rr *db.DocRepo
	if rr, err = d.DB.Docs(db.TableRiskRules); err != nil {
		return nil, err
	}
	s.rules = ruleRepo{rr}
	if s.redac, err = d.DB.Docs(db.TableRedactionRules); err != nil {
		return nil, err
	}
	if s.wins, err = d.DB.Docs(db.TableMaintenanceWindows); err != nil {
		return nil, err
	}
	s.store = d.Approvals
	if s.store == nil {
		if d.Store.Logger == nil {
			d.Store.Logger = d.Logger
		}
		st, err := NewDBStore(d.DB, d.Store)
		if err != nil {
			return nil, err
		}
		s.store = st
	}
	if s.engine, err = risk.NewEngine(risk.Policy{Default: d.Default}, d.Clock); err != nil {
		return nil, err
	}
	s.hub = newHub(d.StreamQueue, d.MaxStreams)
	s.unsubs = append(s.unsubs, s.store.Subscribe(s.hub.publish))
	if w, ok := s.store.(interface {
		WatchCreated(func(contracts.Approval)) func()
	}); ok {
		s.unsubs = append(s.unsubs, w.WatchCreated(s.hub.publish))
	} else {
		s.store = &publishingStore{Store: s.store, pub: s.hub.publish}
	}
	if err := s.Rebuild(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// Close detaches from the approval store.
func (s *Service) Close() {
	for _, u := range s.unsubs {
		u()
	}
	s.hub.closeAll()
}

// Engine returns the policy engine (the pointer is stable; policy swaps in
// place on every rebuild).
func (s *Service) Engine() *risk.Engine { return s.engine }

// Approvals returns the approval store. Use it (not the store passed in
// Deps) for TXFilter/ActionGuard so creations reach the approval stream.
func (s *Service) Approvals() risk.Store { return s.store }

// Redaction returns the compiled redaction rule set (defaults + DB + vendor).
func (s *Service) Redaction() *redact.RuleSet { return s.rs.Load() }

// Run drives approval expiry and cross-process sync until ctx ends (when the
// store is a DBStore; otherwise ExpireDue every second).
func (s *Service) Run(ctx context.Context) {
	if st, ok := s.store.(*DBStore); ok {
		st.Run(ctx)
		return
	}
	if ps, ok := s.store.(*publishingStore); ok {
		if st, ok := ps.Store.(*DBStore); ok {
			st.Run(ctx)
			return
		}
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = s.store.ExpireDue(ctx)
		}
	}
}

func (s *Service) loadDocs(ctx context.Context, repo *db.DocRepo) ([]db.Doc, error) {
	var out []db.Doc
	cursor := ""
	for len(out) < s.d.MaxRows {
		p, err := repo.List(ctx, db.DocListOptions{ListOptions: db.ListOptions{Cursor: cursor, Limit: 1000}})
		if err != nil {
			return nil, err
		}
		out = append(out, p.Items...)
		if p.NextCursor == "" {
			break
		}
		cursor = p.NextCursor
	}
	if len(out) > s.d.MaxRows {
		out = out[:s.d.MaxRows]
	}
	return out, nil
}

func ruleFromDoc(d db.Doc) (RiskRule, error) {
	var r RiskRule
	if err := d.Decode(&r); err != nil {
		return r, err
	}
	normalizeStored(&r)
	if r.Origin == "" {
		r.Origin = OriginUser
	}
	if r.Origin == OriginUser {
		r.ID = d.ID
	}
	r.Name, r.Enabled, r.CreatedAt, r.UpdatedAt = d.Name, d.Enabled, d.CreatedAt, d.UpdatedAt
	return r, nil
}

func windowFromDoc(d db.Doc) (Window, error) {
	var w Window
	if err := d.Decode(&w); err != nil {
		return w, err
	}
	w.ID, w.Name, w.Enabled, w.CreatedAt, w.UpdatedAt = d.ID, d.Name, d.Enabled, d.CreatedAt, d.UpdatedAt
	return w, nil
}

func redactionFromDoc(d db.Doc) (RedactionRule, error) {
	var r RedactionRule
	if err := d.Decode(&r); err != nil {
		return r, err
	}
	r.ID, r.Name, r.Enabled, r.CreatedAt, r.UpdatedAt = d.ID, d.Name, d.Enabled, d.CreatedAt, d.UpdatedAt
	return r, nil
}

// Rebuild reloads all policy tables and sources and swaps the engine policy.
func (s *Service) Rebuild(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rebuildLocked(ctx)
}

func (s *Service) rebuildLocked(ctx context.Context) error {
	sn := &snapshot{rows: map[string]sourceRow{}, defaults: map[string]RiskRule{}}
	docs, err := s.loadDocs(ctx, s.wins)
	if err != nil {
		return err
	}
	winIDs := map[string]bool{}
	var pw []risk.Window
	var pre []risk.PreAuthorization
	for _, d := range docs {
		w, err := windowFromDoc(d)
		if err == nil {
			_, err = risk.WindowActive(w.Window, time.Time{})
		}
		if err != nil {
			s.log.Warn("riskapi: skipping invalid maintenance window", "id", d.ID, "err", err)
			continue
		}
		sn.windows = append(sn.windows, w)
		winIDs[w.ID] = true
		if w.Enabled {
			pw = append(pw, w.Window)
			if pa, ok := w.PreAuthorization(); ok {
				if err := checkPreAuth(w); err != nil {
					s.log.Warn("riskapi: skipping invalid window pre-authorization", "id", d.ID, "err", err)
				} else {
					pre = append(pre, pa)
				}
			}
		} else {
			pw = append(pw, risk.Window{ID: w.ID, Name: w.Name})
		}
	}
	if docs, err = s.loadDocs(ctx, s.rules.DocRepo); err != nil {
		return err
	}
	ids := map[string]bool{}
	for _, d := range docs {
		r, err := ruleFromDoc(d)
		if err != nil {
			s.log.Warn("riskapi: skipping undecodable risk rule", "id", d.ID, "err", err)
			continue
		}
		if r.Origin != OriginUser {
			if _, dup := sn.rows[r.ID]; dup {
				_ = s.rules.Delete(ctx, d.ID) // keep one row per source rule
				continue
			}
			sn.rows[r.ID] = sourceRow{docID: d.ID, rule: r}
			continue
		}
		sn.user = append(sn.user, r)
		ids[r.ID] = true
	}
	loaded := map[string]bool{}
	for _, src := range []struct {
		origin string
		fn     RuleSource
	}{{OriginVendor, s.d.VendorRules}, {OriginPlugin, s.d.PluginRules}} {
		if src.fn == nil {
			continue
		}
		rs, err := src.fn(ctx)
		if err != nil {
			s.log.Warn("riskapi: rule source failed", "origin", src.origin, "err", err)
			// Keep its materialized rows (last known rules).
			for _, row := range sn.rows {
				if row.rule.Origin == src.origin && !ids[row.rule.ID] {
					ids[row.rule.ID] = true
					sn.source = append(sn.source, row.rule)
				}
			}
			continue
		}
		loaded[src.origin] = true
		for _, r := range rs {
			if r.ID == "" || ids[r.ID] {
				s.log.Warn("riskapi: skipping source rule with empty or duplicate id", "origin", src.origin, "id", r.ID)
				continue
			}
			ids[r.ID] = true
			rr := RiskRule{RiskRule: r.RiskRule, Kind: r.Kind, Origin: src.origin}
			rr.Name = ruleName(rr)
			sn.defaults[r.ID] = rr
			row, ok := sn.rows[r.ID]
			if ok && row.rule.Overridden {
				rr.Enabled, rr.Overridden = row.rule.Enabled, true
				if ao := row.rule.ActionOverride; ao != "" && validAction(ao) {
					rr.Action, rr.ActionOverride = ao, ao
				}
			}
			if err := s.materialize(ctx, sn, rr, row, ok); err != nil {
				return err
			}
			rr = sn.rows[r.ID].rule
			sn.source = append(sn.source, rr)
		}
	}
	// Drop rows of rules a successfully loaded source no longer supplies.
	for id, row := range sn.rows {
		if loaded[row.rule.Origin] && !ids[id] {
			if err := s.rules.Delete(ctx, row.docID); err != nil && !db.IsNotFound(err) {
				return err
			}
			delete(sn.rows, id)
		}
	}
	all := append(append([]RiskRule(nil), sn.user...), sn.source...)
	sort.SliceStable(all, func(i, j int) bool { return all[i].Priority > all[j].Priority })
	pol := risk.Policy{Windows: pw, PreAuth: pre, Default: s.d.Default}
	for _, r := range all {
		if !r.Enabled {
			continue
		}
		if err := checkRule(r, winIDs); err != nil {
			s.log.Warn("riskapi: skipping invalid risk rule", "id", r.ID, "err", err)
			continue
		}
		re, _ := regexp.Compile(r.Pattern)
		sn.matchers = append(sn.matchers, matcher{r: r, re: re})
		pol.Rules = append(pol.Rules, r.Rule())
	}
	if err := s.engine.SetPolicy(pol); err != nil {
		return err
	}
	if docs, err = s.loadDocs(ctx, s.redac); err != nil {
		return err
	}
	var red []contracts.RedactionRule
	for _, d := range docs {
		r, err := redactionFromDoc(d)
		if err == nil && r.Enabled {
			err = checkRedaction(r.RedactionRule)
		}
		if err != nil {
			s.log.Warn("riskapi: skipping invalid redaction rule", "id", d.ID, "err", err)
			continue
		}
		sn.redaction = append(sn.redaction, r)
		if r.Enabled {
			red = append(red, r.RedactionRule)
		}
	}
	if s.d.VendorRedaction != nil {
		if vr, err := s.d.VendorRedaction(ctx); err != nil {
			s.log.Warn("riskapi: vendor redaction source failed", "err", err)
		} else {
			for _, r := range vr {
				if checkRedaction(r) == nil {
					red = append(red, r)
				}
			}
		}
	}
	rs, err := redact.Compile(red, s.d.RedactOptions)
	if err != nil {
		return err
	}
	sn.compiled = red
	s.rs.Store(rs)
	s.snap.Store(sn)
	return nil
}

// materialize writes the source rule row when it differs from the table,
// so the broker compiling risk_rules sees vendor and plugin rules too.
func (s *Service) materialize(ctx context.Context, sn *snapshot, rr RiskRule, row sourceRow, exists bool) error {
	body := rr
	body.CreatedAt, body.UpdatedAt = time.Time{}, time.Time{}
	if exists {
		cur := row.rule
		cur.CreatedAt, cur.UpdatedAt = time.Time{}, time.Time{}
		if sameRule(cur, body) {
			return nil
		}
		d, err := s.rules.Update(ctx, row.docID, ruleName(body), body, body.Enabled)
		if err != nil {
			return err
		}
		rr.CreatedAt, rr.UpdatedAt = d.CreatedAt, d.UpdatedAt
		sn.rows[rr.ID] = sourceRow{docID: row.docID, rule: rr}
		return nil
	}
	d, err := s.rules.Create(ctx, ruleName(body), body, body.Enabled)
	if err != nil {
		return err
	}
	rr.CreatedAt, rr.UpdatedAt = d.CreatedAt, d.UpdatedAt
	sn.rows[rr.ID] = sourceRow{docID: d.ID, rule: rr}
	return nil
}

func ruleName(r RiskRule) string {
	if strings.TrimSpace(r.Name) != "" {
		return r.Name
	}
	return r.ID
}

// checkRule validates a rule against the known window ids.
func checkRule(r RiskRule, windows map[string]bool) error {
	if strings.TrimSpace(r.Name) == "" {
		return restInvalid("name", "required")
	}
	if r.Pattern == "" {
		return restInvalid("pattern", "required")
	}
	if _, err := regexp.Compile(r.Pattern); err != nil {
		return restInvalid("pattern", err.Error())
	}
	if !validAction(r.Action) {
		return restInvalid("action", "must be block, confirm, approval or allow")
	}
	if r.Kind != risk.MatchLine && r.Kind != risk.MatchAction {
		return restInvalid("kind", "must be 0 (line) or 1 (action)")
	}
	if err := risk.ParseScope(r.Scope); err != nil {
		return restInvalid("scope", err.Error())
	}
	for _, src := range r.Sources {
		if !validSource(src) {
			return restInvalid("sources", "unknown source "+string(src))
		}
	}
	if r.MaintenanceWindow != "" && !windows[r.MaintenanceWindow] {
		return restInvalid("maintenance_window", "unknown maintenance window "+r.MaintenanceWindow)
	}
	return nil
}

func checkRedaction(r contracts.RedactionRule) error {
	if strings.TrimSpace(r.Name) == "" {
		return restInvalid("name", "required")
	}
	if r.Pattern == "" {
		return restInvalid("pattern", "required")
	}
	r.Enabled = true
	if _, err := redact.Compile([]contracts.RedactionRule{r}, redact.Options{NoDefaults: true}); err != nil {
		return restInvalid("pattern", err.Error())
	}
	return nil
}

func validAction(a contracts.RiskAction) bool {
	switch a {
	case contracts.RiskBlock, contracts.RiskConfirm, contracts.RiskApproval, contracts.RiskAllow:
		return true
	}
	return false
}

func validSource(s contracts.Source) bool {
	switch s {
	case contracts.SourceWeb, contracts.SourceREST, contracts.SourceMCP, contracts.SourceMacro, contracts.SourceWorkflow,
		contracts.SourceRFC2217, contracts.SourceTCP, contracts.SourceTrigger, contracts.SourceSystem, contracts.SourcePlugin:
		return true
	}
	return false
}

func restInvalid(field, msg string) *contracts.Error {
	e := contracts.Errf(contracts.ErrInvalid, field+": "+msg)
	e.Details = map[string]any{"field": field}
	return e
}

func (s *Service) windowIDs() map[string]bool {
	m := map[string]bool{}
	for _, w := range s.snap.Load().windows {
		m[w.ID] = true
	}
	return m
}

// reload asks the broker to reload; failures become a warning.
func (s *Service) reload(ctx context.Context) string {
	if s.d.Reloader == nil {
		return ""
	}
	if err := s.d.Reloader.ReloadPolicy(ctx); err != nil {
		s.log.Warn("riskapi: broker policy reload failed", "err", err)
		return "policy saved but broker reload failed: " + err.Error()
	}
	return ""
}

// afterWrite rebuilds (s.mu held) and reloads after unlocking.
func (s *Service) commit(ctx context.Context, write func() error) (string, error) {
	s.mu.Lock()
	err := write()
	if err == nil {
		err = s.rebuildLocked(ctx)
	}
	s.mu.Unlock()
	if err != nil {
		return "", err
	}
	return s.reload(ctx), nil
}

// ---- risk rules ----

func normalizeRule(r *RiskRule) {
	if rest, ok := strings.CutPrefix(r.Pattern, risk.ActionPrefix); ok {
		r.Pattern, r.Kind = rest, risk.MatchAction
	}
	if r.Scope == "" {
		r.Scope = "global"
	}
	r.Origin = OriginUser
}

func stripMeta[T any](v T, clear func(*T)) T { clear(&v); return v }

// Rules lists user and source rules sorted by id.
func (s *Service) Rules() []RiskRule {
	sn := s.snap.Load()
	out := append(append([]RiskRule(nil), sn.user...), sn.source...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Rule returns a rule by id (user or source).
func (s *Service) Rule(id string) (RiskRule, error) {
	sn := s.snap.Load()
	for _, r := range sn.user {
		if r.ID == id {
			return r, nil
		}
	}
	for _, r := range sn.source {
		if r.ID == id {
			return r, nil
		}
	}
	return RiskRule{}, contracts.Errf(contracts.ErrNotFound, "risk rule "+id+" not found")
}

// CreateRule stores a new user rule.
func (s *Service) CreateRule(ctx context.Context, r RiskRule) (RiskRule, string, error) {
	normalizeRule(&r)
	if err := checkRule(r, s.windowIDs()); err != nil {
		return RiskRule{}, "", err
	}
	warn, err := s.commit(ctx, func() error {
		body := stripMeta(r, func(x *RiskRule) { x.CreatedAt, x.UpdatedAt = time.Time{}, time.Time{} })
		d, err := s.rules.Create(ctx, r.Name, body, r.Enabled)
		if err != nil {
			return err
		}
		body.ID = d.ID
		_, err = s.rules.Update(ctx, d.ID, r.Name, body, r.Enabled)
		r.ID = d.ID
		return err
	})
	if err != nil {
		return RiskRule{}, "", err
	}
	out, err := s.Rule(r.ID)
	return out, warn, err
}

// UpdateRule replaces a user rule, or (for vendor/plugin rules) stores an
// enabled and/or action override; other fields of source rules must be
// unchanged.
func (s *Service) UpdateRule(ctx context.Context, id string, r RiskRule) (RiskRule, string, error) {
	cur, err := s.Rule(id)
	if err != nil {
		return RiskRule{}, "", err
	}
	var warn string
	if cur.Origin != OriginUser {
		if r.Action == "" {
			r.Action = cur.Action
		}
		if !validAction(r.Action) {
			return RiskRule{}, "", restInvalid("action", "must be block, confirm, approval or allow")
		}
		want := cur
		want.Enabled, want.Action = r.Enabled, r.Action
		// Clients may echo back the override bookkeeping fields.
		r.Overridden, r.ActionOverride = cur.Overridden, cur.ActionOverride
		if !sameRule(want, r) {
			return RiskRule{}, "", contracts.Errf(contracts.ErrInvalid, cur.Origin+" rules: only enabled and action can be changed")
		}
		ao := r.Action
		if def, ok := s.snap.Load().defaults[id]; ok && def.Action == ao {
			ao = "" // back to the default action
		}
		warn, err = s.commit(ctx, func() error { return s.setOverride(ctx, cur, r.Enabled, ao, true) })
	} else {
		normalizeRule(&r)
		r.ID = id
		if err := checkRule(r, s.windowIDs()); err != nil {
			return RiskRule{}, "", err
		}
		warn, err = s.commit(ctx, func() error {
			body := stripMeta(r, func(x *RiskRule) { x.CreatedAt, x.UpdatedAt = time.Time{}, time.Time{} })
			_, err := s.rules.Update(ctx, id, r.Name, body, r.Enabled)
			return err
		})
	}
	if err != nil {
		return RiskRule{}, "", err
	}
	out, err := s.Rule(id)
	return out, warn, err
}

// sameRule compares the user-visible definition (ignoring timestamps).
func sameRule(a, b RiskRule) bool {
	a.CreatedAt, a.UpdatedAt, b.CreatedAt, b.UpdatedAt = time.Time{}, time.Time{}, time.Time{}, time.Time{}
	if b.Origin == "" {
		b.Origin = a.Origin
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

// setOverride writes a source rule row with the given enabled state and
// action override ("" = the source default action); overridden=false reverts
// to the source default.
func (s *Service) setOverride(ctx context.Context, r RiskRule, enabled bool, action contracts.RiskAction, overridden bool) error {
	r.Enabled, r.Overridden, r.ActionOverride = enabled, overridden, action
	if def, ok := s.snap.Load().defaults[r.ID]; ok {
		r.Action = def.Action
	}
	if action != "" {
		r.Action = action
	}
	r.CreatedAt, r.UpdatedAt = time.Time{}, time.Time{}
	if row, ok := s.snap.Load().rows[r.ID]; ok {
		_, err := s.rules.Update(ctx, row.docID, ruleName(r), r, enabled)
		return err
	}
	_, err := s.rules.Create(ctx, ruleName(r), r, enabled)
	return err
}

// DeleteRule deletes a user rule, or reverts a source rule's override.
func (s *Service) DeleteRule(ctx context.Context, id string) (string, error) {
	cur, err := s.Rule(id)
	if err != nil {
		return "", err
	}
	if cur.Origin != OriginUser {
		def, ok := s.snap.Load().defaults[id]
		if !cur.Overridden || !ok {
			return "", contracts.Errf(contracts.ErrConflict, cur.Origin+" rules cannot be deleted; disable them instead")
		}
		return s.commit(ctx, func() error { return s.setOverride(ctx, cur, def.Enabled, "", false) })
	}
	return s.commit(ctx, func() error { return s.rules.Delete(ctx, id) })
}

// ---- maintenance windows ----

func (s *Service) withActive(w Window) Window {
	w.Active = w.Enabled && s.engine.WindowOpen(w.ID)
	return w
}

// Windows lists maintenance windows (Active computed now).
func (s *Service) Windows() []Window {
	ws := s.snap.Load().windows
	out := make([]Window, len(ws))
	for i, w := range ws {
		out[i] = s.withActive(w)
	}
	return out
}

// ActiveWindows lists enabled windows open now.
func (s *Service) ActiveWindows() []Window {
	out := []Window{}
	for _, w := range s.Windows() {
		if w.Active {
			out = append(out, w)
		}
	}
	return out
}

// GetWindow returns a window by id.
func (s *Service) GetWindow(id string) (Window, error) {
	for _, w := range s.snap.Load().windows {
		if w.ID == id {
			return s.withActive(w), nil
		}
	}
	return Window{}, contracts.Errf(contracts.ErrNotFound, "maintenance window "+id+" not found")
}

func checkWindow(w Window) error {
	if strings.TrimSpace(w.Name) == "" {
		return restInvalid("name", "required")
	}
	w.ID = "x"
	if _, err := risk.WindowActive(w.Window, time.Time{}); err != nil {
		return restInvalid("window", err.Error())
	}
	return checkPreAuth(w)
}

func windowBody(w Window) Window {
	w.Active, w.CreatedAt, w.UpdatedAt = false, time.Time{}, time.Time{}
	return w
}

// CreateWindow stores a new window.
func (s *Service) CreateWindow(ctx context.Context, w Window) (Window, string, error) {
	normalizeWindow(&w)
	if err := checkWindow(w); err != nil {
		return Window{}, "", err
	}
	warn, err := s.commit(ctx, func() error {
		d, err := s.wins.Create(ctx, w.Name, windowBody(w), w.Enabled)
		if err != nil {
			return err
		}
		w.ID = d.ID
		_, err = s.wins.Update(ctx, d.ID, w.Name, windowBody(w), w.Enabled)
		return err
	})
	if err != nil {
		return Window{}, "", err
	}
	out, err := s.GetWindow(w.ID)
	return out, warn, err
}

// UpdateWindow replaces a window.
func (s *Service) UpdateWindow(ctx context.Context, id string, w Window) (Window, string, error) {
	if _, err := s.GetWindow(id); err != nil {
		return Window{}, "", err
	}
	w.ID = id
	normalizeWindow(&w)
	if err := checkWindow(w); err != nil {
		return Window{}, "", err
	}
	warn, err := s.commit(ctx, func() error {
		_, err := s.wins.Update(ctx, id, w.Name, windowBody(w), w.Enabled)
		return err
	})
	if err != nil {
		return Window{}, "", err
	}
	out, err := s.GetWindow(id)
	return out, warn, err
}

// DeleteWindow deletes a window no rule references.
func (s *Service) DeleteWindow(ctx context.Context, id string) (string, error) {
	if _, err := s.GetWindow(id); err != nil {
		return "", err
	}
	for _, r := range s.Rules() {
		if r.MaintenanceWindow == id {
			e := contracts.Errf(contracts.ErrConflict, "maintenance window "+id+" is referenced by risk rule "+r.ID)
			e.Details = map[string]any{"rule_id": r.ID}
			return "", e
		}
	}
	return s.commit(ctx, func() error { return s.wins.Delete(ctx, id) })
}

// ---- redaction rules ----

// RedactionRules lists the stored redaction rules.
func (s *Service) RedactionRules() []RedactionRule {
	return append([]RedactionRule(nil), s.snap.Load().redaction...)
}

// GetRedaction returns a redaction rule by id.
func (s *Service) GetRedaction(id string) (RedactionRule, error) {
	for _, r := range s.snap.Load().redaction {
		if r.ID == id {
			return r, nil
		}
	}
	return RedactionRule{}, contracts.Errf(contracts.ErrNotFound, "redaction rule "+id+" not found")
}

func redactionBody(r RedactionRule) RedactionRule {
	if r.Scope == "" {
		r.Scope = "global"
	}
	r.CreatedAt, r.UpdatedAt = time.Time{}, time.Time{}
	return r
}

// CreateRedaction stores a new redaction rule.
func (s *Service) CreateRedaction(ctx context.Context, r RedactionRule) (RedactionRule, string, error) {
	r = redactionBody(r)
	if err := checkRedactionRule(r); err != nil {
		return RedactionRule{}, "", err
	}
	warn, err := s.commit(ctx, func() error {
		d, err := s.redac.Create(ctx, r.Name, r, r.Enabled)
		if err != nil {
			return err
		}
		r.ID = d.ID
		_, err = s.redac.Update(ctx, d.ID, r.Name, r, r.Enabled)
		return err
	})
	if err != nil {
		return RedactionRule{}, "", err
	}
	out, err := s.GetRedaction(r.ID)
	return out, warn, err
}

// UpdateRedaction replaces a redaction rule.
func (s *Service) UpdateRedaction(ctx context.Context, id string, r RedactionRule) (RedactionRule, string, error) {
	if _, err := s.GetRedaction(id); err != nil {
		return RedactionRule{}, "", err
	}
	r = redactionBody(r)
	r.ID = id
	if err := checkRedactionRule(r); err != nil {
		return RedactionRule{}, "", err
	}
	warn, err := s.commit(ctx, func() error {
		_, err := s.redac.Update(ctx, id, r.Name, r, r.Enabled)
		return err
	})
	if err != nil {
		return RedactionRule{}, "", err
	}
	out, err := s.GetRedaction(id)
	return out, warn, err
}

// DeleteRedaction deletes a redaction rule.
func (s *Service) DeleteRedaction(ctx context.Context, id string) (string, error) {
	if _, err := s.GetRedaction(id); err != nil {
		return "", err
	}
	return s.commit(ctx, func() error { return s.redac.Delete(ctx, id) })
}

// RedactText masks secrets in text for a vendor/profile target.
func (s *Service) RedactText(text string, t redact.Target) string {
	return s.rs.Load().RedactString(text, t)
}

// ---- evaluation ----

func scopeApplies(scope string, t risk.Target) bool {
	k, id, ok := strings.Cut(strings.TrimSpace(scope), ":")
	if !ok {
		return true // global
	}
	switch strings.ToLower(k) {
	case "vendor":
		return t.Vendor != "" && strings.EqualFold(t.Vendor, id)
	case "profile":
		return t.Profile != "" && t.Profile == id
	case "device":
		return t.Device != "" && t.Device == id
	}
	return false
}

// Matches lists every enabled rule matching text (windows not applied;
// WindowOpen tells whether a gated rule is currently in force).
func (s *Service) Matches(kind risk.MatchKind, text string, t risk.Target, src contracts.Source) []MatchedRule {
	out := []MatchedRule{}
	for _, m := range s.snap.Load().matchers {
		r := m.r
		if r.Kind != kind || !scopeApplies(r.Scope, t) {
			continue
		}
		if len(r.Sources) > 0 && !containsSource(r.Sources, src) {
			continue
		}
		if !m.re.MatchString(text) {
			continue
		}
		mr := MatchedRule{RuleID: r.ID, Name: r.Name, Action: r.Action, Scope: r.Scope, Origin: r.Origin, Window: r.MaintenanceWindow}
		if r.MaintenanceWindow != "" {
			mr.WindowOpen = s.engine.WindowOpen(r.MaintenanceWindow)
		}
		out = append(out, mr)
	}
	return out
}

func containsSource(ss []contracts.Source, s contracts.Source) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// splitLines splits TX text on CR and LF, dropping empty lines; a text
// without content yields one empty line.
func splitLines(text string) []string {
	parts := strings.FieldsFunc(text, func(r rune) bool { return r == '\r' || r == '\n' })
	if len(parts) == 0 {
		return []string{text}
	}
	return parts
}

// Target resolves the scope target of a session/device.
func (s *Service) Target(ctx context.Context, sessionID, deviceID string) (risk.Target, error) {
	if s.d.Resolve == nil {
		return risk.Target{Device: deviceID}, nil
	}
	return s.d.Resolve(ctx, sessionID, deviceID)
}

// Evaluate runs a side-effect free decision. Multi-line text is split; the
// most severe line decides.
func (s *Service) Evaluate(ctx context.Context, req EvalRequest, p contracts.Principal) (EvalResult, error) {
	if len(req.Text) > maxEvalText {
		return EvalResult{}, restInvalid("text", "too long")
	}
	kind := risk.MatchLine
	switch req.Kind {
	case "", "line":
	case "action":
		kind = risk.MatchAction
	default:
		return EvalResult{}, restInvalid("kind", "must be line or action")
	}
	if req.Source == "" {
		req.Source = p.Source
	}
	if !validSource(req.Source) {
		return EvalResult{}, restInvalid("source", "unknown source "+string(req.Source))
	}
	t, err := s.Target(ctx, req.SessionID, req.DeviceID)
	if err != nil {
		return EvalResult{}, err
	}
	if req.Vendor != "" {
		t.Vendor = req.Vendor
	}
	if req.Profile != "" {
		t.Profile = req.Profile
	}
	if req.DeviceID != "" && t.Device == "" {
		t.Device = req.DeviceID
	}
	p.Source = req.Source
	lines := []string{req.Text}
	if kind == risk.MatchLine {
		lines = splitLines(req.Text)
	}
	res := EvalResult{Target: t, MatchedRules: []MatchedRule{}}
	best := risk.Decision{Verdict: risk.Allow}
	first := true
	for _, ln := range lines {
		d := s.engine.Evaluate(risk.Input{Kind: kind, Text: ln, Principal: p, Target: t})
		if first || d.Verdict.Rank() > best.Verdict.Rank() {
			best, res.Line, first = d, ln, false
		}
		seen := map[string]bool{}
		for _, m := range res.MatchedRules {
			seen[m.RuleID] = true
		}
		for _, m := range s.Matches(kind, ln, t, req.Source) {
			if !seen[m.RuleID] {
				res.MatchedRules = append(res.MatchedRules, m)
			}
		}
	}
	if len(lines) == 1 {
		res.Line = ""
	}
	res.Action, res.RuleID, res.Reason = actionOf(best.Verdict), best.RuleID, best.Reason
	res.Scope, res.Window, res.PreAuthID = best.Scope, best.Window, best.PreAuthID
	return res, nil
}

// ---- approvals ----

// DecidedBy formats a principal as "name@SOURCE".
func DecidedBy(p contracts.Principal) string {
	n := p.Name
	if n == "" {
		n = "anonymous"
	}
	return n + "@" + string(p.Source)
}

type decider interface {
	Decide(ctx context.Context, id string, st contracts.ApprovalState, decidedBy, comment string) (contracts.Approval, error)
}

// DecideOptions are optional inputs of DecideWith.
type DecideOptions struct {
	Comment string
	// Confirm is the typed phrase for critical approvals (see
	// CheckConfirmPhrase).
	Confirm string
}

// CheckConfirmPhrase enforces the typed confirmation of a critical
// approval under the global mode (risk.ConfirmClick / ConfirmPhraseRun /
// ConfirmPhraseDevice; "" = default). click needs nothing; phrase_run needs
// RUN; phrase_device needs the current device name (currentName, when the
// resolver knows it) or the name the prompt showed (context.confirm_phrase /
// device_name), so a rename between hold and confirm never traps the user.
// Comparison ignores case, surrounding space and Unicode compatibility forms.
func CheckConfirmPhrase(a contracts.Approval, typed, mode, currentName string) error {
	if crit, _ := a.Context["critical"].(bool); !crit {
		return nil
	}
	mode = risk.NormalizeConfirmMode(mode)
	if mode == risk.ConfirmClick {
		return nil
	}
	accepted := []string{risk.RunPhrase}
	if mode == risk.ConfirmPhraseDevice {
		shown, _ := a.Context["confirm_phrase"].(string)
		devName, _ := a.Context["device_name"].(string)
		accepted = accepted[:0]
		for _, n := range []string{currentName, shown, devName} {
			if strings.TrimSpace(n) != "" {
				accepted = append(accepted, strings.TrimSpace(n))
			}
		}
		if len(accepted) == 0 {
			accepted = append(accepted, risk.RunPhrase)
		}
	}
	if risk.PhraseMatches(typed, accepted...) {
		return nil
	}
	phrase := accepted[0]
	e := restInvalid("confirm", "type "+strconv.Quote(phrase)+" to confirm this critical command")
	e.Details["confirm_phrase"] = phrase
	e.Details["confirm_mode"] = mode
	return e
}

// currentConfirmMode is the live global critical-confirmation mode.
func (s *Service) currentConfirmMode(ctx context.Context) string {
	return risk.NormalizeConfirmMode(s.d.DB.Settings().CriticalConfirmation(ctx))
}

// currentDeviceName is the device's name right now ("" when unknown).
func (s *Service) currentDeviceName(ctx context.Context, a contracts.Approval) string {
	if s.d.Resolve == nil || (a.SessionID == "" && a.DeviceID == "") {
		return ""
	}
	t, err := s.d.Resolve(ctx, a.SessionID, a.DeviceID)
	if err != nil {
		return ""
	}
	return t.DeviceName
}

// Decide approves or denies an approval on behalf of p. MCP principals are
// refused (ADR-024). Notifier failures become a warning.
func (s *Service) Decide(ctx context.Context, id string, approve bool, p contracts.Principal, comment string) (contracts.Approval, string, error) {
	return s.DecideWith(ctx, id, approve, p, DecideOptions{Comment: comment})
}

// DecideWith is Decide with a typed confirmation phrase.
func (s *Service) DecideWith(ctx context.Context, id string, approve bool, p contracts.Principal, o DecideOptions) (contracts.Approval, string, error) {
	comment := o.Comment
	if p.Source == contracts.SourceMCP {
		return contracts.Approval{}, "", contracts.Errf(contracts.ErrForbidden, "approvals cannot be decided through MCP")
	}
	if len(comment) > 4096 {
		return contracts.Approval{}, "", restInvalid("comment", "too long")
	}
	cur, err := s.resolveApproval(ctx, id)
	if err != nil {
		return cur, "", err
	}
	id = cur.ID
	if approve {
		if err := CheckConfirmPhrase(cur, o.Confirm, s.currentConfirmMode(ctx), s.currentDeviceName(ctx, cur)); err != nil {
			return contracts.Approval{}, "", err
		}
	}
	st := contracts.ApprovalDenied
	if approve {
		st = contracts.ApprovalApproved
	}
	by := DecidedBy(p)
	var a contracts.Approval
	store := s.store
	if ps, ok := store.(*publishingStore); ok {
		store = ps.Store
	}
	if dc, ok := store.(decider); ok {
		a, err = dc.Decide(ctx, id, st, by, comment)
	} else if approve {
		a, err = store.Approve(ctx, id, by)
	} else {
		a, err = store.Deny(ctx, id, by)
	}
	if err != nil {
		return a, "", err
	}
	warn := ""
	if s.d.Notifier != nil {
		if nerr := s.d.Notifier.NotifyDecision(ctx, a); nerr != nil {
			s.log.Warn("riskapi: approval decision delivery failed", "approval_id", a.ID, "err", nerr)
			warn = "decision recorded but delivery failed: " + nerr.Error()
		}
	}
	return a, warn, nil
}

// CtxBrokerApproval is the approval Context key linking an app approval to
// the broker-held approval it mirrors (set by the app's broker mirror).
const CtxBrokerApproval = "broker_approval_id"

// Mirror lookup bounds: an interactive client gets the broker's approval id
// in the refusal, and the app-side mirror may appear up to one mirror poll
// later.
var (
	mirrorWait = 5 * time.Second
	mirrorPoll = 100 * time.Millisecond
)

// resolveApproval returns the app approval id refers to: the approval
// itself, or the mirror of the broker-held approval id (waiting up to
// mirrorWait for the mirror to appear).
func (s *Service) resolveApproval(ctx context.Context, id string) (contracts.Approval, error) {
	a, err := s.store.Get(ctx, id)
	if err == nil || !isNotFound(err) {
		return a, err
	}
	deadline := time.Now().Add(mirrorWait)
	for {
		as, lerr := s.store.List(ctx, risk.ListFilter{})
		if lerr == nil {
			for _, m := range as {
				if bid, _ := m.Context[CtxBrokerApproval].(string); bid == id {
					return m, nil
				}
			}
		}
		if !time.Now().Before(deadline) {
			return a, err
		}
		select {
		case <-ctx.Done():
			return a, err
		case <-time.After(mirrorPoll):
		}
	}
}

func isNotFound(err error) bool {
	ce, ok := err.(*contracts.Error)
	return ok && ce.Code == contracts.ErrNotFound
}

// ListApprovals filters approvals (creation order; GET /approvals serves them newest first unless ?order=asc).
func (s *Service) ListApprovals(ctx context.Context, f risk.ListFilter, deviceID string) ([]contracts.Approval, error) {
	limit := f.Limit
	if deviceID != "" {
		f.Limit = 0
	}
	as, err := s.store.List(ctx, f)
	if err != nil {
		return nil, err
	}
	if deviceID == "" {
		return as, nil
	}
	out := make([]contracts.Approval, 0, len(as))
	for _, a := range as {
		if a.DeviceID == deviceID {
			out = append(out, a)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

// PendingCount returns the number of pending approvals.
func (s *Service) PendingCount(ctx context.Context) (int, error) {
	as, err := s.store.List(ctx, risk.ListFilter{State: contracts.ApprovalPending})
	return len(as), err
}

// publishingStore forwards creations to the approval stream for stores that
// cannot report them themselves.
type publishingStore struct {
	risk.Store
	pub func(contracts.Approval)
}

// Decide forwards to the wrapped store's Decide (comment support), else
// Approve / Deny.
func (p *publishingStore) Decide(ctx context.Context, id string, st contracts.ApprovalState, by, comment string) (contracts.Approval, error) {
	if dc, ok := p.Store.(decider); ok {
		return dc.Decide(ctx, id, st, by, comment)
	}
	if st == contracts.ApprovalApproved {
		return p.Store.Approve(ctx, id, by)
	}
	return p.Store.Deny(ctx, id, by)
}

func (p *publishingStore) Create(ctx context.Context, a contracts.Approval) (contracts.Approval, error) {
	a, err := p.Store.Create(ctx, a)
	if err == nil {
		p.pub(a)
	}
	return a, err
}
