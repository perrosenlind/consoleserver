package configmgmt

import (
	"bufio"
	"context"
	"fmt"
	"hash/fnv"
	"io"
	"strings"
)

// LineDiffer is the fallback Differ: a unified line diff with bounded memory.
// Inputs above MaxBytes per side or middles above MaxCells fall back to an
// approximate multiset diff (counts and changed lines, no ordering).
type LineDiffer struct {
	MaxBytes  int64 // per side; default 4 MiB
	MaxCells  int   // LCS table cells; default 4M
	MaxOutput int   // unified output bytes; default 1 MiB
	Context   int   // context lines; default 3
}

func (d LineDiffer) defaults() LineDiffer {
	if d.MaxBytes <= 0 {
		d.MaxBytes = 4 << 20
	}
	if d.MaxCells <= 0 {
		d.MaxCells = 4 << 20
	}
	if d.MaxOutput <= 0 {
		d.MaxOutput = 1 << 20
	}
	if d.Context <= 0 {
		d.Context = 3
	}
	return d
}

type editOp struct {
	kind byte // ' ', '-', '+'
	text string
}

// Diff implements Differ.
func (d LineDiffer) Diff(ctx context.Context, oldName string, old io.Reader, newName string, nw io.Reader) (DiffResult, error) {
	d = d.defaults()
	a, aBig, err := readLinesLimited(old, d.MaxBytes)
	if err != nil {
		return DiffResult{}, err
	}
	b, bBig, err := readLinesLimited(nw, d.MaxBytes)
	if err != nil {
		return DiffResult{}, err
	}
	if aBig || bBig {
		return DiffResult{Approximate: true, Truncated: true, Unified: "(diff skipped: input larger than limit)\n"}, nil
	}
	// Trim common prefix/suffix.
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	am, bm := a[pre:len(a)-suf], b[pre:len(b)-suf]
	var mid []editOp
	approx := false
	if (len(am)+1)*(len(bm)+1) <= d.MaxCells {
		mid = lcsOps(ctx, am, bm)
		if ctx.Err() != nil {
			return DiffResult{}, ctx.Err()
		}
	} else {
		mid, approx = multisetOps(am, bm), true
	}
	ops := make([]editOp, 0, pre+len(mid)+suf)
	for _, l := range a[:pre] {
		ops = append(ops, editOp{' ', l})
	}
	ops = append(ops, mid...)
	for _, l := range a[len(a)-suf:] {
		ops = append(ops, editOp{' ', l})
	}
	res := DiffResult{Approximate: approx}
	for _, o := range ops {
		switch o.kind {
		case '+':
			res.Added++
		case '-':
			res.Removed++
		default:
			res.Unchanged++
		}
	}
	res.Unified, res.Truncated = unified(oldName, newName, ops, d.Context, d.MaxOutput)
	return res, nil
}

func readLinesLimited(r io.Reader, max int64) ([]string, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	lr := &io.LimitedReader{R: r, N: max + 1}
	br := bufio.NewReader(lr)
	var lines []string
	var total int64
	for {
		ln, err := br.ReadString('\n')
		total += int64(len(ln))
		if total > max {
			return nil, true, nil
		}
		if ln != "" {
			lines = append(lines, strings.TrimRight(ln, "\r\n"))
		}
		if err == io.EOF {
			return lines, false, nil
		}
		if err != nil {
			return nil, false, err
		}
	}
}

// lcsOps computes an edit script with an LCS table (caller bounds the size).
func lcsOps(ctx context.Context, a, b []string) []editOp {
	n, m := len(a), len(b)
	w := m + 1
	t := make([]int32, (n+1)*w)
	for i := n - 1; i >= 0; i-- {
		if i%1024 == 0 && ctx.Err() != nil {
			return nil
		}
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				t[i*w+j] = t[(i+1)*w+j+1] + 1
			} else if t[(i+1)*w+j] >= t[i*w+j+1] {
				t[i*w+j] = t[(i+1)*w+j]
			} else {
				t[i*w+j] = t[i*w+j+1]
			}
		}
	}
	ops := make([]editOp, 0, n+m)
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case a[i] == b[j]:
			ops = append(ops, editOp{' ', a[i]})
			i++
			j++
		case t[(i+1)*w+j] >= t[i*w+j+1]:
			ops = append(ops, editOp{'-', a[i]})
			i++
		default:
			ops = append(ops, editOp{'+', b[j]})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, editOp{'-', a[i]})
	}
	for ; j < m; j++ {
		ops = append(ops, editOp{'+', b[j]})
	}
	return ops
}

func lineHash(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

// multisetOps: lines of a not in b are removed, lines of b not in a added.
func multisetOps(a, b []string) []editOp {
	cnt := make(map[uint64]int, len(b))
	for _, l := range b {
		cnt[lineHash(l)]++
	}
	var ops []editOp
	for _, l := range a {
		h := lineHash(l)
		if cnt[h] > 0 {
			cnt[h]--
			ops = append(ops, editOp{' ', l})
		} else {
			ops = append(ops, editOp{'-', l})
		}
	}
	cntA := make(map[uint64]int, len(a))
	for _, l := range a {
		cntA[lineHash(l)]++
	}
	for _, l := range b {
		h := lineHash(l)
		if cntA[h] > 0 {
			cntA[h]--
		} else {
			ops = append(ops, editOp{'+', l})
		}
	}
	return ops
}

// unified renders ops as a unified diff with ctxN context lines.
func unified(oldName, newName string, ops []editOp, ctxN, maxOut int) (string, bool) {
	var sb strings.Builder
	changed := false
	for _, o := range ops {
		if o.kind != ' ' {
			changed = true
			break
		}
	}
	if !changed {
		return "", false
	}
	fmt.Fprintf(&sb, "--- %s\n+++ %s\n", oldName, newName)
	// Positions (1-based) of each op in old/new.
	type pos struct{ a, b int }
	ps := make([]pos, len(ops))
	ai, bi := 1, 1
	for i, o := range ops {
		ps[i] = pos{ai, bi}
		if o.kind != '+' {
			ai++
		}
		if o.kind != '-' {
			bi++
		}
	}
	i := 0
	for i < len(ops) {
		for i < len(ops) && ops[i].kind == ' ' {
			i++
		}
		if i >= len(ops) {
			break
		}
		start := max(i-ctxN, 0)
		end := i
		for end < len(ops) {
			if ops[end].kind != ' ' {
				end++
				continue
			}
			k := end
			for k < len(ops) && ops[k].kind == ' ' && k-end < 2*ctxN+1 {
				k++
			}
			if k < len(ops) && ops[k].kind != ' ' {
				end = k
				continue
			}
			end = min(end+ctxN, len(ops))
			break
		}
		na, nb := 0, 0
		for _, o := range ops[start:end] {
			if o.kind != '+' {
				na++
			}
			if o.kind != '-' {
				nb++
			}
		}
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", ps[start].a, na, ps[start].b, nb)
		for _, o := range ops[start:end] {
			sb.WriteByte(o.kind)
			sb.WriteString(o.text)
			sb.WriteByte('\n')
			if sb.Len() > maxOut {
				sb.WriteString("… (diff truncated)\n")
				return sb.String(), true
			}
		}
		i = end
	}
	return sb.String(), false
}
