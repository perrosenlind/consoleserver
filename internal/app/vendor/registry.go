package vendor

import (
	"sync/atomic"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Registry is an immutable, compiled set of vendor profiles.
type Registry struct {
	manifest       Manifest
	builtinVersion string
	warnings       []string
	profiles       map[string]*Profile
	list           []*Profile
	common         Common
	fp             *fingerprinter
	search         *searchIndex
	tries          map[string]*vendorTries
	risk           map[string][]contracts.RiskRule
	global         []contracts.RiskRule
	redaction      map[string][]contracts.RedactionRule
	highlight      map[string]HighlightSet
}

func (r *Registry) build(profiles map[string]*Profile, order []string, common Common) {
	r.profiles = profiles
	r.common = common
	for _, id := range order {
		r.list = append(r.list, profiles[id])
	}
	r.fp = newFingerprinter(r.list)
	r.search = buildSearchIndex(r.list, common.Synonyms)
	r.tries = buildTries(r.list)
	r.risk = map[string][]contracts.RiskRule{}
	r.redaction = map[string][]contracts.RedactionRule{}
	r.highlight = map[string]HighlightSet{}
	for _, d := range common.Risk {
		r.global = append(r.global, riskRule(d, "global."+d.ID, "global"))
	}
	for _, p := range r.list {
		scope := "vendor:" + p.ID
		for _, d := range p.Risk.Risk {
			r.risk[p.ID] = append(r.risk[p.ID], riskRule(d, "vendor."+p.ID+"."+d.ID, scope))
		}
		for _, d := range p.Risk.Redaction {
			r.redaction[p.ID] = append(r.redaction[p.ID], contracts.RedactionRule{
				ID:      "vendor." + p.ID + "." + d.ID,
				Name:    d.Name,
				Pattern: multiline + d.Pattern,
				Scope:   scope,
				Enabled: d.Enabled == nil || *d.Enabled,
			})
		}
		hs := HighlightSet{Vendor: p.ID}
		hs.Rules = append(hs.Rules, p.Highlight.Rules...)
		hs.Rules = append(hs.Rules, common.Highlight.Rules...)
		r.highlight[p.ID] = hs
	}
}

// Version is the version of the active profile set (runtime manifest if present).
func (r *Registry) Version() string { return r.manifest.Version }

// BuiltinVersion is the version of the embedded profile set.
func (r *Registry) BuiltinVersion() string { return r.builtinVersion }

// Manifest returns the active manifest.
func (r *Registry) Manifest() Manifest { return r.manifest }

// Warnings lists rejected runtime overrides.
func (r *Registry) Warnings() []string { return append([]string(nil), r.warnings...) }

// ProfileInfo is a JSON-able profile summary.
type ProfileInfo struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Platforms []Platform `json:"platforms"`
	Origin    string     `json:"origin"`
	Commands  int        `json:"commands"`
}

// Profiles lists all vendors in stable (directory) order.
func (r *Registry) Profiles() []ProfileInfo {
	out := make([]ProfileInfo, 0, len(r.list))
	for _, p := range r.list {
		out = append(out, ProfileInfo{ID: p.ID, Name: p.Name, Platforms: p.Platforms, Origin: p.Origin, Commands: len(p.CLI.Commands)})
	}
	return out
}

// Get returns the full profile of vendor id. The returned profile must not be modified.
func (r *Registry) Get(id string) (*Profile, bool) {
	p, ok := r.profiles[id]
	return p, ok
}

// HighlightSet is the JSON-able highlight data for the web terminal: vendor
// rules first, then common rules. Patterns are JavaScript-compatible; Flags
// holds "i" for case-insensitive rules.
type HighlightSet struct {
	Vendor string          `json:"vendor,omitempty"`
	Rules  []HighlightRule `json:"rules"`
}

// HighlightRules returns highlight rules for vendor; unknown or "" vendor
// yields only the common rules.
func (r *Registry) HighlightRules(vendor string) HighlightSet {
	if hs, ok := r.highlight[vendor]; ok {
		return hs
	}
	return HighlightSet{Rules: append([]HighlightRule(nil), r.common.Highlight.Rules...)}
}

// multiline is prefixed to exported risk/redaction patterns so that ^ and $
// anchor at line boundaries when a multi-line TX blob (paste, macro) or a log
// chunk is matched as a whole.
const multiline = "(?m)"

// RiskRules returns default risk rules (scope vendor:<id>) for vendor, or for
// all vendors when vendor is "".
//
// Contract: patterns are written per command line. They are exported with a
// (?m) prefix so a "\n"-separated blob also works, but consumers should split
// TX input on both "\r" and "\n" (terminals send CR for Enter) and evaluate
// each line; a bare-CR-separated blob is otherwise only anchored at its start.
// Platform restrictions of the YAML rules are not representable in
// contracts.RiskRule and are dropped (rules apply vendor-wide).
func (r *Registry) RiskRules(vendor string) []contracts.RiskRule {
	if vendor != "" {
		return append([]contracts.RiskRule(nil), r.risk[vendor]...)
	}
	out := append([]contracts.RiskRule(nil), r.global...)
	for _, p := range r.list {
		out = append(out, r.risk[p.ID]...)
	}
	return out
}

// GlobalRiskRules returns the global default risk rules of common.yaml
// (ids "global.<id>", scope global). RiskRules("") includes them.
func (r *Registry) GlobalRiskRules() []contracts.RiskRule {
	return append([]contracts.RiskRule(nil), r.global...)
}

func riskRule(d RiskDef, id, scope string) contracts.RiskRule {
	return contracts.RiskRule{
		ID:          id,
		Name:        d.Name,
		Pattern:     multiline + d.Pattern,
		Scope:       scope,
		Action:      contracts.RiskAction(d.Action),
		Enabled:     d.Enabled == nil || *d.Enabled,
		Consequence: d.Consequence,
		Critical:    d.Critical,
	}
}

// RedactionRules returns default redaction rules for vendor ("" = all vendors).
func (r *Registry) RedactionRules(vendor string) []contracts.RedactionRule {
	if vendor != "" {
		return append([]contracts.RedactionRule(nil), r.redaction[vendor]...)
	}
	var out []contracts.RedactionRule
	for _, p := range r.list {
		out = append(out, r.redaction[p.ID]...)
	}
	return out
}

// Store holds the current Registry and swaps it atomically on reload, so
// readers never take a lock.
type Store struct {
	cur  atomic.Pointer[Registry]
	opts Options
}

// NewStore loads a registry with opts.
func NewStore(opts Options) (*Store, error) {
	r, err := Load(opts)
	if err != nil {
		return nil, err
	}
	s := &Store{opts: opts}
	s.cur.Store(r)
	return s, nil
}

// Registry returns the current registry.
func (s *Store) Registry() *Registry { return s.cur.Load() }

// Reload re-reads built-in and runtime profiles; on error the current
// registry stays active.
func (s *Store) Reload() (*Registry, error) {
	r, err := Load(s.opts)
	if err != nil {
		return s.cur.Load(), err
	}
	s.cur.Store(r)
	return r, nil
}
