// Package policy wires the broker's TX policy chain (risk rules, approvals,
// maintenance windows; internal/app/risk) and log redaction
// (internal/app/redact) to rules stored in the shared database plus the
// built-in vendor defaults (internal/app/vendor).
//
// Rule sources, merged on every Reload:
//
//   - vendor defaults: risk and redaction rules of every built-in vendor
//     profile (scope vendor:<id>);
//   - DB document table risk_rules: body is a contracts.RiskRule (id, name
//     and enabled come from the row); a row with the id of a vendor default
//     replaces it (e.g. to disable it);
//   - DB document table redaction_rules: body is a contracts.RedactionRule;
//   - DB document table maintenance_windows: body is a risk.Window.
//
// Invalid rules are dropped one by one (reported by Reload), so a single bad
// regex never voids the whole policy. The app calls
// POST /broker/v1/policy/reload after changing rules.
//
// Scope targets: serial sessions resolve adapter -> device; the vendor is
// the linked device's inventory vendor (a manual/locked value is simply what
// is stored there), else the passive identification the app persisted for
// the adapter (settings key inventory.identified.<adapterId>). Vendor names
// are normalized to vendor profile ids; a name no profile knows counts as
// unknown. ssh/telnet sessions use their target as profile id. Targets are
// cached per session for targetTTL (unknownTargetTTL while the vendor is
// unknown) and dropped on every Reload, so a new device link or
// identification takes effect without a restart. While the vendor is unknown
// the risk engine applies every vendor's approval/confirm/block rules
// (risk package doc, "unknown vendor").
//
// Until a policy has been loaded successfully, automation sources are
// refused (unavailable: policy not loaded) while interactive sources pass
// (ADR-022 §3), so console access survives a broken database.
package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/redact"
	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/broker/session"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// Limits.
const (
	maxRules         = 2000
	maxTargetCache   = 1024
	targetTTL        = 30 * time.Second
	unknownTargetTTL = 5 * time.Second
)

// LocalShellVendor is the risk target vendor of local shell sessions.
const LocalShellVendor = "linux"

// identifiedPrefix is the settings key prefix of the app's persisted passive
// identification per adapter (internal/app/inventory).
const identifiedPrefix = "inventory.identified."

// identified mirrors the fields of inventory.Identified the broker needs.
type identified struct {
	Vendor string `json:"vendor"`
}

// SessionRef is the kind and target of a session (for scope resolution).
type SessionRef struct {
	Kind   contracts.SessionKind
	Target string
}

// Config configures a Policy.
type Config struct {
	DB *db.DB // nil: vendor defaults only
	// Vendors supplies vendor default rules (nil: none).
	Vendors *vendor.Registry
	// Session looks up a live session (for redaction scope resolution).
	Session func(id string) (SessionRef, bool)
	// Resubmit receives an interactive request held for approval once it is
	// approved; it must enqueue it on the session (asynchronously).
	Resubmit func(sessionID string, req contracts.TXRequest)
	// Events receives risk audit events (blocked, approvals ...).
	Events risk.EventSink
	Logger *slog.Logger
	Now    func() time.Time
	// ApprovalHoldKey keys the HMAC of persisted held requests (see
	// ApprovalStoreConfig.HoldKey); keep it outside the DB.
	ApprovalHoldKey []byte
}

// Summary describes a loaded policy.
type Summary struct {
	Version        int       `json:"version"`
	LoadedAt       time.Time `json:"loaded_at"`
	RiskRules      int       `json:"risk_rules"`
	RedactionRules int       `json:"redaction_rules"`
	Windows        int       `json:"windows"`
	Dropped        []string  `json:"dropped,omitempty"` // "<table>/<id>: <reason>"
}

type cachedTarget struct {
	risk    risk.Target
	expires time.Time
}

// Policy is the broker policy chain. Safe for concurrent use.
type Policy struct {
	cfg       Config
	log       *slog.Logger
	engine    *risk.Engine
	approvals *ApprovalStore
	filter    *risk.TXFilter
	redactor  *redact.Redactor // log copy (used by the log writers)
	view      *redact.Redactor // ring copy: replay and live fan-out (separate state)
	loaded    atomic.Bool

	mu      sync.Mutex
	summary Summary
	targets map[string]cachedTarget
}

// New builds a policy with an empty rule set; call Reload.
func New(cfg Config) *Policy {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = contracts.Now
	}
	p := &Policy{cfg: cfg, log: cfg.Logger.With("component", "broker.policy"), targets: map[string]cachedTarget{}}
	p.engine, _ = risk.NewEngine(risk.Policy{}, cfg.Now)
	p.approvals = NewApprovalStore(ApprovalStoreConfig{DB: cfg.DB, Clock: cfg.Now, Events: cfg.Events, Logger: p.log, HoldKey: cfg.ApprovalHoldKey})
	p.redactor = redact.NewRedactor(redact.Config{Resolve: p.redactTarget})
	p.view = redact.NewRedactor(redact.Config{Resolve: p.redactTarget})
	p.filter = risk.NewTXFilter(risk.FilterConfig{
		Engine: p.engine, Store: p.approvals, Resolve: p.resolveRisk, Events: cfg.Events,
		RedactCommand: func(cmd string, t risk.Target) string {
			return p.redactor.Rules().RedactString(cmd, redact.Target{Vendor: t.Vendor, Profile: t.Profile})
		},
		Resubmit:    cfg.Resubmit,
		LineErase:   p.lineErase,
		ConfirmMode: p.confirmMode,
	})
	return p
}

// confirmMode reads the global critical-confirmation setting (held critical
// lines are rare, so no cache).
func (p *Policy) confirmMode() string {
	if p.cfg.DB == nil {
		return risk.ConfirmPhraseRun
	}
	return risk.NormalizeConfirmMode(p.cfg.DB.Settings().CriticalConfirmation(context.Background()))
}

// lineErase is the target vendor's line erase mode (vendor profile
// line_erase); unknown vendor or unset = risk.DefaultLineErase.
func (p *Policy) lineErase(t risk.Target) string {
	if p.cfg.Vendors != nil && t.Vendor != "" {
		if pr, ok := p.cfg.Vendors.Get(t.Vendor); ok && pr.LineErase != "" {
			return pr.LineErase
		}
	}
	return risk.DefaultLineErase
}

// Close releases the filter subscription.
func (p *Policy) Close() { p.filter.Close() }

// LoadApprovals restores persisted approvals after a broker restart (see
// approvals.go). Call once at start, before serving.
func (p *Policy) LoadApprovals(ctx context.Context) (int, error) { return p.approvals.Load(ctx) }

// Approvals returns the approval queue.
func (p *Policy) Approvals() risk.Store { return p.approvals }

// Redactor returns the log redactor (logwriter.Redactor with ObserveRX and
// Flush).
func (p *Policy) Redactor() *redact.Redactor { return p.redactor }

// ViewRedactor returns the redactor for the session ring copy of TX
// (session.Config.TXView). It uses the same rules as Redactor but keeps its
// own per-session line state, because the log writer feeds Redactor with
// the same bytes.
func (p *Policy) ViewRedactor() *redact.Redactor { return p.view }

// Summary returns the last loaded policy summary.
func (p *Policy) Summary() Summary {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.summary
}

// Loaded reports whether a policy was loaded successfully.
func (p *Policy) Loaded() bool { return p.loaded.Load() }

// Run expires approvals until ctx is done.
func (p *Policy) Run(ctx context.Context) { p.approvals.Run(ctx, 5*time.Second) }

// ObserveRX feeds device output to the risk filter's display-line tracker.
func (p *Policy) ObserveRX(sessionID string, data []byte) { p.filter.ObserveRX(sessionID, data) }

// Forget drops per-session state (call on session close).
func (p *Policy) Forget(sessionID string) {
	p.filter.Forget(sessionID)
	p.redactor.Forget(sessionID)
	p.view.Forget(sessionID)
	p.mu.Lock()
	delete(p.targets, sessionID)
	p.mu.Unlock()
}

// Reload rebuilds the policy from the vendor defaults and the database.
// On a database error the previous policy stays in force.
func (p *Policy) Reload(ctx context.Context) (Summary, error) {
	riskRules, redRules := p.vendorRules()
	var windows []risk.Window
	var dropped []string
	if p.cfg.DB != nil {
		var err error
		var userRisk []riskRow
		if userRisk, err = loadDocs(ctx, p.cfg.DB, db.TableRiskRules, decodeRiskRow, &dropped); err != nil {
			return p.Summary(), err
		}
		riskRules = mergeRisk(riskRules, lineRules(userRisk))
		var userRed []contracts.RedactionRule
		if userRed, err = loadDocs(ctx, p.cfg.DB, db.TableRedactionRules, func(d db.Doc) (contracts.RedactionRule, error) {
			var r contracts.RedactionRule
			err := d.Decode(&r)
			r.ID, r.Name, r.Enabled = d.ID, orStr(r.Name, d.Name), d.Enabled
			return r, err
		}, &dropped); err != nil {
			return p.Summary(), err
		}
		redRules = append(redRules, userRed...)
		if windows, err = loadDocs(ctx, p.cfg.DB, db.TableMaintenanceWindows, func(d db.Doc) (risk.Window, error) {
			var w risk.Window
			err := d.Decode(&w)
			w.ID, w.Name = d.ID, orStr(w.Name, d.Name)
			if !d.Enabled {
				w.Weekly, w.OneOff = nil, nil // a disabled window is never open
			}
			return w, err
		}, &dropped); err != nil {
			return p.Summary(), err
		}
	}

	// Validate windows, then each rule on its own, so one bad entry is
	// dropped instead of voiding the policy.
	var goodWin []risk.Window
	for _, w := range windows {
		if _, err := risk.NewEngine(risk.Policy{Windows: []risk.Window{w}}, p.cfg.Now); err != nil {
			dropped = append(dropped, fmt.Sprintf("%s/%s: %v", db.TableMaintenanceWindows, w.ID, err))
			continue
		}
		goodWin = append(goodWin, w)
	}
	var good []risk.Rule
	for _, r := range risk.RulesFromContract(riskRules) {
		if _, err := risk.NewEngine(risk.Policy{Rules: []risk.Rule{r}, Windows: goodWin}, p.cfg.Now); err != nil {
			dropped = append(dropped, fmt.Sprintf("%s/%s: %v", db.TableRiskRules, r.ID, err))
			continue
		}
		good = append(good, r)
	}
	if err := p.engine.SetPolicy(risk.Policy{Rules: good, Windows: goodWin, Default: risk.Allow}); err != nil {
		return p.Summary(), err
	}
	var goodRed []contracts.RedactionRule
	for _, r := range redRules {
		if _, err := redact.Compile([]contracts.RedactionRule{r}, redact.Options{NoDefaults: true}); err != nil {
			dropped = append(dropped, fmt.Sprintf("%s/%s: %v", db.TableRedactionRules, r.ID, err))
			continue
		}
		goodRed = append(goodRed, r)
	}
	rs, err := redact.Compile(goodRed, redact.Options{})
	if err != nil {
		return p.Summary(), err
	}
	p.redactor.SetRules(rs)
	p.view.SetRules(rs)

	p.mu.Lock()
	p.summary = Summary{Version: p.summary.Version + 1, LoadedAt: p.cfg.Now(), RiskRules: len(good), RedactionRules: rs.Len(),
		Windows: len(goodWin), Dropped: dropped}
	p.targets = map[string]cachedTarget{} // device/vendor links may have changed
	sum := p.summary
	p.mu.Unlock()
	p.loaded.Store(true)
	for _, d := range dropped {
		p.log.Warn("policy entry dropped", "entry", d)
	}
	p.log.Info("policy loaded", "version", sum.Version, "risk_rules", sum.RiskRules, "redaction_rules", sum.RedactionRules, "windows", sum.Windows)
	return sum, nil
}

func (p *Policy) vendorRules() ([]contracts.RiskRule, []contracts.RedactionRule) {
	if p.cfg.Vendors == nil {
		return nil, nil
	}
	return p.cfg.Vendors.RiskRules(""), p.cfg.Vendors.RedactionRules("")
}

// riskRow is a risk_rules row body as riskapi writes it (a superset of
// contracts.RiskRule).
type riskRow struct {
	contracts.RiskRule
	Kind   risk.MatchKind `json:"kind"`
	Origin string         `json:"origin,omitempty"`
}

// decodeRiskRow converts a risk_rules row. User rules are keyed by the row
// id; rows that mirror a vendor/plugin rule (origin != user) carry that
// rule's id in the body and are keyed by it, so they replace the vendor
// default (with the user's enabled/action override) instead of running
// next to it.
func decodeRiskRow(d db.Doc) (riskRow, error) {
	var r riskRow
	err := d.Decode(&r)
	if r.Origin == "" || r.Origin == "user" || r.ID == "" {
		r.ID = d.ID
	}
	r.Name, r.Enabled = orStr(r.Name, d.Name), d.Enabled
	return r, err
}

// lineRules drops action rules (the broker only checks TX lines).
func lineRules(rs []riskRow) []contracts.RiskRule {
	out := make([]contracts.RiskRule, 0, len(rs))
	for _, r := range rs {
		if r.Kind == risk.MatchLine {
			out = append(out, r.RiskRule)
		}
	}
	return out
}

// mergeRisk overlays user rules on defaults by id.
func mergeRisk(defaults, user []contracts.RiskRule) []contracts.RiskRule {
	byID := map[string]int{}
	out := append([]contracts.RiskRule(nil), defaults...)
	for i, r := range out {
		byID[r.ID] = i
	}
	for _, r := range user {
		if i, ok := byID[r.ID]; ok {
			out[i] = r
			continue
		}
		out = append(out, r)
	}
	return out
}

func loadDocs[T any](ctx context.Context, d *db.DB, table string, conv func(db.Doc) (T, error), dropped *[]string) ([]T, error) {
	repo, err := d.Docs(table)
	if err != nil {
		return nil, err
	}
	var out []T
	cursor := ""
	for len(out) < maxRules {
		page, err := repo.List(ctx, db.DocListOptions{Limit: 1000, Cursor: cursor})
		if err != nil {
			return nil, err
		}
		for _, doc := range page.Items {
			v, err := conv(doc)
			if err != nil {
				*dropped = append(*dropped, fmt.Sprintf("%s/%s: %v", table, doc.ID, err))
				continue
			}
			out = append(out, v)
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	return out, nil
}

func orStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// resolveTarget maps a session to its scope target (cached per session).
func (p *Policy) resolveTarget(ctx context.Context, id string, kind contracts.SessionKind, target string) (risk.Target, error) {
	now := p.cfg.Now()
	p.mu.Lock()
	if c, ok := p.targets[id]; ok && now.Before(c.expires) {
		p.mu.Unlock()
		return c.risk, nil
	}
	p.mu.Unlock()
	var t risk.Target
	switch kind {
	case contracts.KindSSH, contracts.KindTelnet:
		// The far end is unknown (could be network gear): the unknown-vendor
		// union applies.
		t.Profile = target
	case contracts.KindShell:
		// The console server's own Linux shell is known not to be network
		// gear: no vendor union (global rules still apply).
		t.Vendor = LocalShellVendor
	case contracts.KindSerial:
		if p.cfg.DB != nil && target != "" {
			var err error
			if t, err = p.serialTarget(ctx, target); err != nil {
				return t, err
			}
		}
	}
	ttl := targetTTL
	if t.Vendor == "" {
		ttl = unknownTargetTTL
	}
	p.mu.Lock()
	if len(p.targets) >= maxTargetCache {
		p.targets = map[string]cachedTarget{}
	}
	p.targets[id] = cachedTarget{risk: t, expires: now.Add(ttl)}
	p.mu.Unlock()
	return t, nil
}

// serialTarget resolves an adapter: linked device (id, name, inventory
// vendor), else the persisted identification of the adapter.
func (p *Policy) serialTarget(ctx context.Context, adapterID string) (risk.Target, error) {
	var t risk.Target
	a, err := p.cfg.DB.Adapters().Get(ctx, adapterID)
	if err != nil && !db.IsNotFound(err) {
		return t, err
	}
	if err == nil && a.DeviceID != "" {
		t.Device = a.DeviceID
		dv, err := p.cfg.DB.Devices().Get(ctx, a.DeviceID)
		if err != nil && !db.IsNotFound(err) {
			return t, err
		}
		t.DeviceName = dv.Name
		t.Vendor = p.normVendor(dv.Inventory.Vendor.Value)
	}
	if t.Vendor == "" {
		var id identified
		err := p.cfg.DB.Settings().Get(ctx, identifiedPrefix+adapterID, &id)
		if err != nil && !db.IsNotFound(err) {
			p.log.Debug("identification lookup failed", "adapter", adapterID, "err", err)
		}
		if err == nil {
			t.Vendor = p.normVendor(id.Vendor)
		}
	}
	return t, nil
}

// normVendor maps a vendor name to a vendor profile id (id, name or alias,
// case-insensitive). Without a registry the lowercased name is used; with
// one, a name no profile knows is "" (unknown), so the unknown-vendor union
// protects it instead of no vendor rules at all.
func (p *Policy) normVendor(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" || p.cfg.Vendors == nil {
		return v
	}
	if _, ok := p.cfg.Vendors.Get(v); ok {
		return v
	}
	for _, pi := range p.cfg.Vendors.Profiles() {
		pr, _ := p.cfg.Vendors.Get(pi.ID)
		if strings.EqualFold(pr.Name, v) {
			return pr.ID
		}
		for _, al := range pr.Aliases {
			if strings.EqualFold(al, v) {
				return pr.ID
			}
		}
	}
	return ""
}

func (p *Policy) resolveRisk(ctx context.Context, s contracts.Session) (risk.Target, error) {
	return p.resolveTarget(ctx, s.ID, s.Kind, s.Target)
}

func (p *Policy) redactTarget(sessionID string) redact.Target {
	if p.cfg.Session == nil {
		return redact.Target{}
	}
	ref, ok := p.cfg.Session(sessionID)
	if !ok {
		return redact.Target{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	t, err := p.resolveTarget(ctx, sessionID, ref.Kind, ref.Target)
	if err != nil {
		p.log.Warn("redaction scope lookup failed; global rules only", "session", sessionID, "err", err)
	}
	return redact.Target{Vendor: t.Vendor, Profile: t.Profile}
}

// Check implements session.TXFilter on top of the risk TXFilter.
func (p *Policy) Check(ctx context.Context, si session.SessionInfo, req contracts.TXRequest) (session.Decision, error) {
	if !p.loaded.Load() && !risk.DefaultInteractive(req.Principal.Source) {
		e := contracts.Errf(contracts.ErrUnavailable, "policy not loaded")
		return session.Decision{Action: session.Block, Reason: e.Message, RuleID: "builtin.policy-not-loaded", Err: e}, nil
	}
	interactive := risk.DefaultInteractive(req.Principal.Source)
	if !interactive {
		// Holds of approvals restored after a broker restart (the filter
		// only knows approvals created by this process).
		if id, allow, ok := p.approvals.checkRestored(si.ID, req); ok {
			if allow {
				return session.Decision{Action: session.Allow, ApprovalID: id, Reason: "approved (" + id + ")"}, nil
			}
			rd := risk.Decision{Verdict: risk.Block, ApprovalID: id, Reason: "approval " + id + " pending for this client"}
			ce, _ := rd.Err().(*contracts.Error)
			return session.Decision{Action: session.Block, ApprovalID: id, Reason: rd.Reason, Err: ce}, nil
		}
	}
	target := si.Target
	if si.Kind == contracts.KindSerial && si.AdapterID != "" {
		target = si.AdapterID
	}
	d, err := p.filter.Check(ctx, contracts.Session{ID: si.ID, Kind: si.Kind, Target: target, TXMode: si.TXMode, TXOwner: si.TXOwner}, req)
	if d.Verdict.Held() && d.ApprovalID != "" && !interactive {
		p.approvals.recordHold(d.ApprovalID, si.ID, req)
	}
	var ce *contracts.Error
	if err != nil && !errors.As(err, &ce) {
		return session.Decision{}, err
	}
	out := session.Decision{RuleID: d.RuleID, Reason: d.Reason, ApprovalID: d.ApprovalID, Err: ce, Audited: d.Audited}
	switch d.Verdict {
	case risk.Allow:
		if err != nil {
			return session.Decision{}, err
		}
		out.Action = session.Allow
	case risk.Block:
		out.Action = session.Block
	case risk.NeedsApproval, risk.NeedsConfirm:
		out.Action = session.NeedsApproval
	default:
		return session.Decision{}, contracts.Errf(contracts.ErrInternal, "unknown risk verdict")
	}
	return out, nil
}

var _ session.TXFilter = (*Policy)(nil)

// ApprovalList is the GET /broker/v1/approvals response body.
func (p *Policy) list(ctx context.Context, f risk.ListFilter) ([]contracts.Approval, error) {
	as, err := p.approvals.List(ctx, f)
	if as == nil {
		as = []contracts.Approval{}
	}
	sort.SliceStable(as, func(i, j int) bool { return as[i].CreatedAt.Before(as[j].CreatedAt) })
	return as, err
}

// decodeBody decodes a small JSON body.
func decodeBody(b []byte, v any) error {
	if len(b) == 0 {
		return nil
	}
	return json.Unmarshal(b, v)
}
