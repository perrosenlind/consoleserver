package vendor

import (
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Rule kinds.
const (
	kindPrompt = iota
	kindBanner
	kindRule
)

const maxFieldLen = 128

// fpRule is a compiled fingerprint rule.
type fpRule struct {
	id       string
	vendor   int
	bit      int // index into vendor hit bitset
	kind     int
	weight   int
	evid     int
	platform int // attributed platform index, -1 none
	re       *regexp.Regexp
	// prefilter: a literal that must occur in the line (lit, or litFold lowercased).
	lit     string
	litFold bool
	capIdx  [len(fieldNames)]int // submatch index per field, 0 = none
	platCap int
	set     [len(fieldNames)]string
	setPlat int
	maps    map[string]map[string]string // field -> lowercased key -> value
}

// fingerprinter holds all compiled rules of a registry.
type fingerprinter struct {
	vendors  []*Profile
	platIdx  []map[string]int
	lineRule []*fpRule // all rules matched against completed lines
	tailRule []*fpRule // prompt rules matched against the unterminated tail
	nbits    []int
}

func newFingerprinter(profiles []*Profile) *fingerprinter {
	f := &fingerprinter{vendors: profiles}
	for vi, p := range profiles {
		pi := map[string]int{}
		for i, pl := range p.Platforms {
			pi[pl.ID] = i
		}
		f.platIdx = append(f.platIdx, pi)
		bit := 0
		add := func(rules []MatchRule, kind int) {
			for i := range rules {
				mr := &rules[i]
				if mr.re == nil {
					continue
				}
				r := &fpRule{id: mr.ID, vendor: vi, bit: bit, kind: kind, weight: mr.Weight, evid: mr.Weight, platform: -1, re: mr.re, setPlat: -1}
				if mr.Evidence != nil {
					r.evid = *mr.Evidence
				}
				bit++
				if mr.Platform != "" {
					r.platform = pi[mr.Platform]
				}
				for si, n := range mr.re.SubexpNames() {
					if n == FieldPlatform {
						r.platCap = si
					} else if fi := fieldIndex(n); fi >= 0 {
						r.capIdx[fi] = si
					}
				}
				for k, v := range mr.Set {
					if k == FieldPlatform {
						r.setPlat = pi[v]
					} else if fi := fieldIndex(k); fi >= 0 {
						r.set[fi] = v
					}
				}
				if len(mr.Map) > 0 {
					r.maps = map[string]map[string]string{}
					for fld, m := range mr.Map {
						lm := make(map[string]string, len(m))
						for k, v := range m {
							lm[strings.ToLower(k)] = v
						}
						r.maps[fld] = lm
					}
				}
				r.lit, r.litFold = requiredLiteral(mr.re.String())
				f.lineRule = append(f.lineRule, r)
				if kind == kindPrompt {
					f.tailRule = append(f.tailRule, r)
				}
			}
		}
		add(p.Fingerprint.Prompts, kindPrompt)
		add(p.Fingerprint.Banners, kindBanner)
		add(p.Fingerprint.Rules, kindRule)
		f.nbits = append(f.nbits, bit)
	}
	return f
}

// requiredLiteral returns the longest literal (>= 3 bytes) that every match
// must contain, for cheap prefiltering. fold reports a case-insensitive literal
// (returned lowercased).
func requiredLiteral(pattern string) (lit string, fold bool) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return "", false
	}
	re = re.Simplify()
	consider := func(n *syntax.Regexp) {
		if n.Op != syntax.OpLiteral {
			return
		}
		s := string(n.Rune)
		f := n.Flags&syntax.FoldCase != 0
		if f {
			s = strings.ToLower(s)
		}
		if len(s) > len(lit) {
			lit, fold = s, f
		}
	}
	switch re.Op {
	case syntax.OpLiteral:
		consider(re)
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			consider(sub)
			if sub.Op == syntax.OpCapture && len(sub.Sub) == 1 {
				consider(sub.Sub[0])
			}
		}
	}
	if len(lit) < 3 {
		return "", false
	}
	return lit, fold
}

// fieldEv is the best evidence for one field.
type fieldEv struct {
	val    string
	weight int
	rule   string
}

type vendorEv struct {
	miss   float64 // product of (1 - w/100) over distinct matched rules
	hits   []uint64
	plat   []float64 // per platform miss product
	fields [len(fieldNames)]fieldEv
}

type evidence struct {
	v []vendorEv
}

func (f *fingerprinter) newEvidence() evidence {
	ev := evidence{v: make([]vendorEv, len(f.vendors))}
	for i := range ev.v {
		ev.v[i].miss = 1
		ev.v[i].hits = make([]uint64, (f.nbits[i]+63)/64)
		ev.v[i].plat = make([]float64, len(f.vendors[i].Platforms))
		for j := range ev.v[i].plat {
			ev.v[i].plat[j] = 1
		}
	}
	return ev
}

func (e evidence) clone() evidence {
	out := evidence{v: make([]vendorEv, len(e.v))}
	for i, v := range e.v {
		out.v[i] = v
		out.v[i].hits = append([]uint64(nil), v.hits...)
		out.v[i].plat = append([]float64(nil), v.plat...)
	}
	return out
}

// matchLine evaluates rules against one line. lower is the lowercased line.
func (f *fingerprinter) matchLine(rules []*fpRule, line, lower string, ev *evidence) {
	for _, r := range rules {
		if r.lit != "" {
			if r.litFold {
				if !strings.Contains(lower, r.lit) {
					continue
				}
			} else if !strings.Contains(line, r.lit) {
				continue
			}
		}
		m := r.re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		f.apply(r, m, ev)
	}
}

func (f *fingerprinter) apply(r *fpRule, m []string, ev *evidence) {
	v := &ev.v[r.vendor]
	w := float64(r.evid) / 100
	word, bit := r.bit/64, uint64(1)<<(uint(r.bit)%64)
	first := v.hits[word]&bit == 0
	v.hits[word] |= bit

	plat := r.platform
	if r.setPlat >= 0 {
		plat = r.setPlat
	}
	if r.platCap > 0 && r.platCap < len(m) {
		if id := r.mapValue(FieldPlatform, m[r.platCap]); id != "" {
			if pi, ok := f.platIdx[r.vendor][id]; ok {
				plat = pi
			}
		}
	}
	if first {
		v.miss *= 1 - w
		if plat >= 0 {
			v.plat[plat] *= 1 - w
		}
	}
	for fi := range fieldNames {
		val := r.set[fi]
		if ci := r.capIdx[fi]; ci > 0 && ci < len(m) && m[ci] != "" {
			val = r.mapValue(fieldNames[fi], m[ci])
		}
		if val == "" {
			continue
		}
		// Higher weight wins; at equal weight the first value is kept, except
		// for prompts where the latest prompt reflects the current state.
		if fe := &v.fields[fi]; r.weight > fe.weight || (r.weight == fe.weight && r.kind == kindPrompt) {
			fe.val, fe.weight, fe.rule = val, r.weight, r.id
		}
	}
}

func (r *fpRule) mapValue(field, raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'`)
	if len(s) > maxFieldLen {
		s = s[:maxFieldLen]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	if m, ok := r.maps[field]; ok {
		if v, ok := m[strings.ToLower(s)]; ok {
			return v
		}
	}
	return s
}

// FieldValue is a fingerprinted inventory value.
type FieldValue struct {
	Value      string  `json:"value"`
	Confidence float64 `json:"confidence"`
	Rule       string  `json:"rule"`
}

// Candidate is a vendor with its confidence.
type Candidate struct {
	Vendor     string  `json:"vendor"`
	Platform   string  `json:"platform,omitempty"`
	Confidence float64 `json:"confidence"`
}

// FingerprintResult is the outcome of fingerprinting.
type FingerprintResult struct {
	Vendor             string                `json:"vendor,omitempty"`
	VendorName         string                `json:"vendor_name,omitempty"`
	Platform           string                `json:"platform,omitempty"`
	Confidence         float64               `json:"confidence"`
	PlatformConfidence float64               `json:"platform_confidence"`
	Fields             map[string]FieldValue `json:"fields,omitempty"`
	Candidates         []Candidate           `json:"candidates,omitempty"`
}

const maxCandidates = 5

func (f *fingerprinter) result(ev evidence) FingerprintResult {
	var res FingerprintResult
	cands := make([]Candidate, 0, len(ev.v))
	best, bestConf := -1, 0.0
	for i, v := range ev.v {
		c := round3(1 - v.miss)
		if c <= 0 {
			continue
		}
		pl, _ := f.platform(i, v)
		cands = append(cands, Candidate{Vendor: f.vendors[i].ID, Platform: pl, Confidence: c})
		if c > bestConf {
			best, bestConf = i, c
		}
	}
	sort.SliceStable(cands, func(a, b int) bool { return cands[a].Confidence > cands[b].Confidence })
	if len(cands) > maxCandidates {
		cands = cands[:maxCandidates]
	}
	res.Candidates = cands
	if best < 0 {
		return res
	}
	v := ev.v[best]
	p := f.vendors[best]
	res.Vendor, res.VendorName, res.Confidence = p.ID, p.Name, bestConf
	res.Platform, res.PlatformConfidence = f.platform(best, v)
	res.Fields = map[string]FieldValue{}
	for fi, fe := range v.fields {
		if fe.val != "" {
			res.Fields[fieldNames[fi]] = FieldValue{Value: fe.val, Confidence: round3(min(float64(fe.weight)/100, bestConf)), Rule: fe.rule}
		}
	}
	return res
}

func (f *fingerprinter) platform(vi int, v vendorEv) (string, float64) {
	bp, bc := -1, 0.0
	for i, miss := range v.plat {
		if c := 1 - miss; c > bc {
			bp, bc = i, c
		}
	}
	p := f.vendors[vi]
	if bp < 0 {
		if len(p.Platforms) == 1 {
			return p.Platforms[0].ID, round3(1 - v.miss)
		}
		return "", 0
	}
	return p.Platforms[bp].ID, round3(bc)
}

func round3(x float64) float64 {
	return float64(int(x*1000+0.5)) / 1000
}

// Fingerprint identifies the vendor/platform and inventory fields from a
// complete chunk of console/SSH output.
func (r *Registry) Fingerprint(text string) FingerprintResult {
	s := r.NewStream(StreamOptions{MaxBytes: -1})
	_, _ = s.Write([]byte(text))
	return s.Result()
}

// StreamOptions bounds a Stream.
type StreamOptions struct {
	// Window is the maximum line length kept (bytes); longer lines are
	// evaluated in Window-sized pieces. Default 4096, max 65536.
	Window int
	// MaxBytes stops evaluation after this many input bytes (default 4 MiB, <0 unlimited).
	MaxBytes int64
}

// Stream is an incremental fingerprinter fed with RX bytes. Write never
// blocks and never fails; memory is bounded by Window. Safe for concurrent use.
type Stream struct {
	mu       sync.Mutex
	fp       *fingerprinter
	line     []byte
	window   int
	esc      escState
	ev       evidence
	total    int64
	maxBytes int64
	lower    []byte
}

const (
	defaultWindow   = 4096
	maxWindow       = 65536
	defaultMaxBytes = 4 << 20
)

// NewStream returns a streaming fingerprinter over r's rules.
func (r *Registry) NewStream(opts StreamOptions) *Stream {
	w := opts.Window
	if w <= 0 {
		w = defaultWindow
	}
	if w > maxWindow {
		w = maxWindow
	}
	mb := opts.MaxBytes
	if mb == 0 {
		mb = defaultMaxBytes
	}
	return &Stream{fp: r.fp, window: w, maxBytes: mb, line: make([]byte, 0, min(w, 256)), ev: r.fp.newEvidence()}
}

// Write consumes RX bytes. It always returns len(p), nil.
func (s *Stream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(p)
	if s.maxBytes >= 0 {
		left := s.maxBytes - s.total
		if left <= 0 {
			return n, nil
		}
		if int64(len(p)) > left {
			p = p[:left]
		}
	}
	s.total += int64(len(p))
	for _, c := range p {
		if !s.esc.printable(c) {
			continue
		}
		switch {
		case c == '\n' || c == '\r':
			s.flush()
		case c == '\b' || c == 0x7f:
			if len(s.line) > 0 {
				s.line = s.line[:len(s.line)-1]
			}
		case c == '\t':
			s.push(' ')
		case c < 0x20:
		default:
			s.push(c)
		}
	}
	return n, nil
}

func (s *Stream) push(c byte) {
	if len(s.line) >= s.window {
		s.flush()
	}
	s.line = append(s.line, c)
}

func (s *Stream) flush() {
	if len(s.line) > 0 {
		s.eval(s.fp.lineRule, &s.ev)
	}
	s.line = s.line[:0]
}

func (s *Stream) eval(rules []*fpRule, ev *evidence) {
	line := string(s.line)
	s.lower = appendLower(s.lower[:0], s.line)
	s.fp.matchLine(rules, line, string(s.lower), ev)
}

func appendLower(dst, src []byte) []byte {
	for _, c := range src {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst = append(dst, c)
	}
	return dst
}

// Result returns the current best result. Prompt rules are also evaluated
// against the unterminated last line (the live prompt) without consuming it.
func (s *Stream) Result() FingerprintResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev := s.ev
	if len(s.line) > 0 {
		ev = s.ev.clone()
		s.eval(s.fp.tailRule, &ev)
	}
	return s.fp.result(ev)
}

// Exhausted reports whether the MaxBytes budget is used up.
func (s *Stream) Exhausted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.maxBytes >= 0 && s.total >= s.maxBytes
}

// Reset discards all evidence (e.g. after a different device was connected).
func (s *Stream) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.line = s.line[:0]
	s.esc = escState{}
	s.ev = s.fp.newEvidence()
	s.total = 0
}

// Probes returns the probes for vendor/platform ("" = all vendors /
// platforms). Active probes are only included when allowActive is set.
func (r *Registry) Probes(vendor, platform string, allowActive bool) []Probe {
	var out []Probe
	for _, p := range r.list {
		if vendor != "" && p.ID != vendor {
			continue
		}
		for _, pr := range p.Fingerprint.Probes {
			if pr.Kind == ProbeActive && !allowActive {
				continue
			}
			if platform != "" && len(pr.Platforms) > 0 && !contains(pr.Platforms, platform) {
				continue
			}
			out = append(out, pr)
		}
	}
	return out
}

// ApplyInventory merges a fingerprint result into inv. Locked fields and
// manually set fields are never overwritten. Nothing is applied when the
// result confidence is below minConfidence. It returns the updated inventory
// and the names of changed fields.
func ApplyInventory(inv contracts.DeviceInventory, res FingerprintResult, minConfidence float64) (contracts.DeviceInventory, []string) {
	if res.Vendor == "" || res.Confidence < minConfidence {
		return inv, nil
	}
	var changed []string
	set := func(name string, f *contracts.InventoryField, val string) {
		if val == "" || f.Locked || f.Source == "manual" || f.Value == val {
			return
		}
		f.Value, f.Source = val, "fingerprint"
		changed = append(changed, name)
	}
	set("vendor", &inv.Vendor, res.Vendor)
	if res.PlatformConfidence >= minConfidence {
		set(FieldPlatform, &inv.Platform, res.Platform)
	}
	set(FieldHostname, &inv.Hostname, res.Fields[FieldHostname].Value)
	set(FieldModel, &inv.Model, res.Fields[FieldModel].Value)
	set(FieldSerial, &inv.Serial, res.Fields[FieldSerial].Value)
	set(FieldVersion, &inv.Version, res.Fields[FieldVersion].Value)
	set(FieldHARole, &inv.HARole, res.Fields[FieldHARole].Value)
	return inv, changed
}
