package diff

import (
	"strconv"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// UnifiedResult is a unified diff with summary stats. Text is "" when the
// inputs compare identical under the given options.
type UnifiedResult struct {
	Text        string `json:"unified"`
	Stats       Stats  `json:"stats"`
	Identical   bool   `json:"identical"`
	Approximate bool   `json:"approximate,omitempty"`
}

// Unified renders a unified diff ("---"/"+++" headers, "@@" hunks) with
// opt.Context lines of context. Ignored comment lines appear inside hunks as
// ordinary -/+/space lines (so the output stays a valid patch) but never
// start a hunk on their own. "\ No newline at end of file" markers are not
// emitted.
func Unified(left, right string, opt Options) (*UnifiedResult, error) {
	if opt.Context < 0 || opt.Context > MaxContext {
		return nil, contracts.Errf(contracts.ErrInvalid, "context out of range")
	}
	p, approx, err := prepare(left, right, opt)
	if err != nil {
		return nil, err
	}
	stats := countStats(p.mergeIgnored(pairRows(p.rows)))
	res := &UnifiedResult{Stats: stats, Identical: stats.Changes() == 0, Approximate: approx}
	if res.Identical {
		return res, nil
	}
	rows := p.mergeIgnored(p.rows)

	// Prefix counts of left/right lines before each row, for hunk headers.
	preA := make([]int, len(rows)+1)
	preB := make([]int, len(rows)+1)
	var sig []int
	for i, r := range rows {
		preA[i+1], preB[i+1] = preA[i], preB[i]
		if r.a >= 0 {
			preA[i+1]++
		}
		if r.b >= 0 {
			preB[i+1]++
		}
		if !r.ignored && r.op != OpEqual {
			sig = append(sig, i)
		}
	}

	ll, rl := opt.LeftLabel, opt.RightLabel
	if ll == "" {
		ll = "left"
	}
	if rl == "" {
		rl = "right"
	}
	var sb strings.Builder
	sb.WriteString("--- " + ll + "\n+++ " + rl + "\n")
	ctx := opt.Context
	for i := 0; i < len(sig); {
		start := max(0, sig[i]-ctx)
		last := sig[i]
		j := i + 1
		for j < len(sig) && sig[j]-last <= 2*ctx+1 {
			last = sig[j]
			j++
		}
		end := min(len(rows), last+ctx+1) // exclusive
		writeHunk(&sb, p, rows[start:end], preA[start], preA[end]-preA[start], preB[start], preB[end]-preB[start])
		i = j
	}
	res.Text = sb.String()
	return res, nil
}

func hunkRange(before, count int) string {
	start := before + 1
	if count == 0 {
		start = before
	}
	if count == 1 {
		return strconv.Itoa(start)
	}
	return strconv.Itoa(start) + "," + strconv.Itoa(count)
}

func writeHunk(sb *strings.Builder, p *prepared, rows []rawRow, aBefore, aCount, bBefore, bCount int) {
	sb.WriteString("@@ -" + hunkRange(aBefore, aCount) + " +" + hunkRange(bBefore, bCount) + " @@\n")
	for _, r := range rows {
		switch r.op {
		case OpEqual:
			sb.WriteString(" " + p.la[r.a] + "\n")
		case OpRemove:
			sb.WriteString("-" + p.la[r.a] + "\n")
		case OpAdd:
			sb.WriteString("+" + p.lb[r.b] + "\n")
		}
	}
}
