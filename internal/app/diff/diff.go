// Package diff computes line-oriented textual diffs, typically between two
// device configurations (§59, §65): a side-by-side view with intra-line spans
// and a classic unified diff. It optionally ignores whitespace changes and
// whole-line comments (per-vendor regex presets or custom patterns).
//
// The core is a hand-written linear-space Myers diff with a cost limit, so
// memory stays O(N+M) and time stays bounded on large, very different inputs
// (the result is then flagged Approximate). Inputs are bounded by
// Options.MaxBytes and Options.MaxLines.
package diff

import (
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Op classifies a row or span.
type Op string

const (
	OpEqual  Op = "equal"
	OpAdd    Op = "add"
	OpRemove Op = "remove"
	OpModify Op = "modify" // rows only: a removed line paired with an added line
)

// Defaults and hard bounds.
const (
	DefaultMaxBytes = 5 << 20 // per side
	DefaultMaxLines = 100_000 // per side
	DefaultMaxCost  = 4096    // Myers search depth per bisection before heuristics
	DefaultContext  = 3       // unified context lines
	MaxContext      = 10_000
	// Intra-line spans are only computed for lines up to this many bytes and for
	// at most maxSpanRows modify rows; beyond that the whole line is one span.
	maxSpanLine = 4096
	maxSpanRows = 20_000
)

// Options controls comparison. The zero value compares exactly with default bounds.
type Options struct {
	IgnoreWhitespace bool `json:"ignore_whitespace,omitempty"` // collapse runs, ignore leading/trailing
	IgnoreComments   bool `json:"ignore_comments,omitempty"`
	// Vendor selects comment presets (see Vendors). With IgnoreComments and
	// neither Vendor nor CommentPatterns set, the "generic" preset is used.
	// If only CommentPatterns is set, only those are used.
	Vendor          string   `json:"vendor,omitempty"`
	CommentPatterns []string `json:"comment_patterns,omitempty"`

	Context int `json:"context,omitempty"` // unified only; 0 = no context lines

	LeftLabel  string `json:"-"` // unified headers
	RightLabel string `json:"-"`

	MaxBytes int `json:"-"` // per side; 0 = DefaultMaxBytes
	MaxLines int `json:"-"` // per side; 0 = DefaultMaxLines
	MaxCost  int `json:"-"` // 0 = DefaultMaxCost; < 0 = unlimited
}

func (o Options) withDefaults() Options {
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultMaxBytes
	}
	if o.MaxLines <= 0 {
		o.MaxLines = DefaultMaxLines
	}
	if o.MaxCost == 0 {
		o.MaxCost = DefaultMaxCost
	}
	return o
}

// Span is a fragment of a line in a modify row.
type Span struct {
	Op   Op     `json:"op"` // equal | add | remove
	Text string `json:"text"`
}

// Row is one row of the side-by-side view. LeftNo/RightNo are 1-based line
// numbers, 0 when the side is absent. Ignored marks comment lines excluded
// from comparison (shown for context, not counted in Stats).
type Row struct {
	Op         Op     `json:"op"`
	LeftNo     int    `json:"left_no,omitempty"`
	RightNo    int    `json:"right_no,omitempty"`
	Left       string `json:"left,omitempty"`
	Right      string `json:"right,omitempty"`
	LeftSpans  []Span `json:"left_spans,omitempty"`
	RightSpans []Span `json:"right_spans,omitempty"`
	Ignored    bool   `json:"ignored,omitempty"`
}

// Stats counts non-ignored rows by op, plus ignored (comment) rows.
type Stats struct {
	Equal    int `json:"equal"`
	Added    int `json:"added"`
	Removed  int `json:"removed"`
	Modified int `json:"modified"`
	Ignored  int `json:"ignored"`
}

// Changes is the number of non-equal, non-ignored rows.
func (s Stats) Changes() int { return s.Added + s.Removed + s.Modified }

// Result is a side-by-side diff.
type Result struct {
	Rows        []Row  `json:"rows"`
	Stats       Stats  `json:"stats"`
	Identical   bool   `json:"identical"`
	Approximate bool   `json:"approximate,omitempty"` // cost limit hit; diff valid but maybe not minimal
	LeftLabel   string `json:"left_label,omitempty"`
	RightLabel  string `json:"right_label,omitempty"`
}

// SplitLines splits text into lines on "\n", dropping one trailing "\r" per
// line (CRLF device output) and not producing an empty final element for a
// trailing newline. "" yields no lines.
func SplitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSuffix(l, "\r")
	}
	return lines
}

// Compare produces the side-by-side diff of left and right.
func Compare(left, right string, opt Options) (*Result, error) {
	raw, approx, err := prepare(left, right, opt)
	if err != nil {
		return nil, err
	}
	paired := pairRows(raw.rows)
	merged := raw.mergeIgnored(paired)
	res := &Result{Rows: make([]Row, 0, len(merged)), Approximate: approx,
		LeftLabel: opt.LeftLabel, RightLabel: opt.RightLabel}
	spanRows := 0
	for _, r := range merged {
		row := Row{Op: r.op, Ignored: r.ignored}
		if r.a >= 0 {
			row.LeftNo, row.Left = r.a+1, raw.la[r.a]
		}
		if r.b >= 0 {
			row.RightNo, row.Right = r.b+1, raw.lb[r.b]
		}
		if r.op == OpModify {
			if spanRows < maxSpanRows {
				row.LeftSpans, row.RightSpans = lineSpans(row.Left, row.Right, opt.IgnoreWhitespace)
				spanRows++
			} else {
				row.LeftSpans = []Span{{OpRemove, row.Left}}
				row.RightSpans = []Span{{OpAdd, row.Right}}
			}
		}
		res.Rows = append(res.Rows, row)
	}
	res.Stats = countStats(merged)
	res.Identical = res.Stats.Changes() == 0
	return res, nil
}

// rawRow references lines by 0-based index (-1 = absent).
type rawRow struct {
	op      Op
	a, b    int
	ignored bool
}

type prepared struct {
	la, lb   []string
	rows     []rawRow // comparison of non-comment lines, unpaired
	ignA     []int    // indices of ignored (comment) lines, ascending
	ignB     []int
	ignWS    bool
	interner map[string]int
}

func checkBounds(text, side string, opt Options) error {
	if len(text) > opt.MaxBytes {
		return &contracts.Error{Code: contracts.ErrResourceLimit, Message: side + " input exceeds size limit",
			Details: map[string]any{"limit_bytes": opt.MaxBytes, "size_bytes": len(text)}}
	}
	n := strings.Count(text, "\n")
	if text != "" && !strings.HasSuffix(text, "\n") {
		n++
	}
	if n > opt.MaxLines {
		return &contracts.Error{Code: contracts.ErrResourceLimit, Message: side + " input exceeds line limit",
			Details: map[string]any{"limit_lines": opt.MaxLines}}
	}
	return nil
}

func prepare(left, right string, opt Options) (*prepared, bool, error) {
	opt = opt.withDefaults()
	if err := checkBounds(left, "left", opt); err != nil {
		return nil, false, err
	}
	if err := checkBounds(right, "right", opt); err != nil {
		return nil, false, err
	}
	pats, err := compileComments(opt)
	if err != nil {
		return nil, false, err
	}
	p := &prepared{la: SplitLines(left), lb: SplitLines(right), ignWS: opt.IgnoreWhitespace,
		interner: make(map[string]int)}

	var keepA, keepB []int
	for i, l := range p.la {
		if pats != nil && isComment(l, pats) {
			p.ignA = append(p.ignA, i)
		} else {
			keepA = append(keepA, i)
		}
	}
	for i, l := range p.lb {
		if pats != nil && isComment(l, pats) {
			p.ignB = append(p.ignB, i)
		} else {
			keepB = append(keepB, i)
		}
	}
	cost := opt.MaxCost
	if cost < 0 {
		cost = 0 // unlimited
	}
	rows, approx := p.compareIdx(keepA, keepB, cost, false)
	p.rows = rows
	return p, approx, nil
}

func (p *prepared) key(line string) int {
	if p.ignWS {
		line = strings.Join(strings.Fields(line), " ")
	}
	id, ok := p.interner[line]
	if !ok {
		id = len(p.interner)
		p.interner[line] = id
	}
	return id
}

// compareIdx diffs the selected lines (by original index) of la and lb.
func (p *prepared) compareIdx(ia, ib []int, cost int, ignored bool) ([]rawRow, bool) {
	ka := make([]int, len(ia))
	for i, x := range ia {
		ka[i] = p.key(p.la[x])
	}
	kb := make([]int, len(ib))
	for i, x := range ib {
		kb[i] = p.key(p.lb[x])
	}
	script, approx := diffInts(ka, kb, cost)
	rows := make([]rawRow, len(script))
	for i, e := range script {
		r := rawRow{a: -1, b: -1, ignored: ignored}
		switch e.op {
		case '=':
			r.op, r.a, r.b = OpEqual, ia[e.a], ib[e.b]
		case '-':
			r.op, r.a = OpRemove, ia[e.a]
		default:
			r.op, r.b = OpAdd, ib[e.b]
		}
		rows[i] = r
	}
	return rows, approx
}

// pairRows turns each change region "remove* add*" into modify rows for the
// first min(removes, adds) pairs, followed by the leftover removes/adds.
func pairRows(rows []rawRow) []rawRow {
	out := make([]rawRow, 0, len(rows))
	for i := 0; i < len(rows); {
		if rows[i].op == OpEqual {
			out = append(out, rows[i])
			i++
			continue
		}
		j := i
		for j < len(rows) && rows[j].op == OpRemove {
			j++
		}
		k := j
		for k < len(rows) && rows[k].op == OpAdd {
			k++
		}
		rem, add := rows[i:j], rows[j:k]
		n := min(len(rem), len(add))
		for x := 0; x < n; x++ {
			out = append(out, rawRow{op: OpModify, a: rem[x].a, b: add[x].b})
		}
		out = append(out, rem[n:]...)
		out = append(out, add[n:]...)
		if k == i { // defensive; cannot happen with diffInts output
			out = append(out, rows[i])
			k = i + 1
		}
		i = k
	}
	return out
}

// mergeIgnored re-inserts comment lines at their original positions. Ignored
// lines landing at the same position on both sides are diffed against each
// other so identical comments show as equal.
func (p *prepared) mergeIgnored(rows []rawRow) []rawRow {
	if len(p.ignA) == 0 && len(p.ignB) == 0 {
		return rows
	}
	out := make([]rawRow, 0, len(rows)+len(p.ignA)+len(p.ignB))
	pa, pb := 0, 0
	flush := func(limA, limB int) {
		sa := pa
		for pa < len(p.ignA) && p.ignA[pa] < limA {
			pa++
		}
		sb := pb
		for pb < len(p.ignB) && p.ignB[pb] < limB {
			pb++
		}
		if sa == pa && sb == pb {
			return
		}
		r, _ := p.compareIdx(p.ignA[sa:pa], p.ignB[sb:pb], DefaultMaxCost, true)
		out = append(out, r...)
	}
	nextA, nextB := nextPositions(rows, func(r rawRow) int { return r.a }), nextPositions(rows, func(r rawRow) int { return r.b })
	for i, r := range rows {
		flush(nextA[i], nextB[i])
		out = append(out, r)
	}
	flush(len(p.la), len(p.lb))
	return out
}

// nextPositions returns, for each row, the index of the next line on one side
// that is at or after this row: the side index of the first row from i on that
// has one, or (if none) the position just after the last line seen before i.
// Ignored lines before that position are emitted ahead of row i, so comments
// on both sides of a change region are aligned with each other.
func nextPositions(rows []rawRow, side func(rawRow) int) []int {
	next := make([]int, len(rows))
	n := -1
	for i := len(rows) - 1; i >= 0; i-- {
		if s := side(rows[i]); s >= 0 {
			n = s
		}
		next[i] = n
	}
	pos := 0
	for i, r := range rows {
		if next[i] < 0 {
			next[i] = pos
		}
		if s := side(r); s >= 0 {
			pos = s + 1
		}
	}
	return next
}

func countStats(rows []rawRow) Stats {
	var s Stats
	for _, r := range rows {
		if r.ignored {
			s.Ignored++
			continue
		}
		switch r.op {
		case OpEqual:
			s.Equal++
		case OpAdd:
			s.Added++
		case OpRemove:
			s.Removed++
		case OpModify:
			s.Modified++
		}
	}
	return s
}
