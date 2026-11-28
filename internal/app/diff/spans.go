package diff

import (
	"unicode"
	"unicode/utf8"
)

type tokClass int

const (
	tokWord tokClass = iota
	tokSpace
	tokPunct
)

func classOf(r rune) tokClass {
	switch {
	case r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r):
		return tokWord
	case unicode.IsSpace(r):
		return tokSpace
	default:
		return tokPunct
	}
}

// tokenize splits a line into word runs, whitespace runs and single
// punctuation runes, so "192.0.2.1" diffs octet by octet.
func tokenize(s string) []string {
	var toks []string
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		c := classOf(r)
		j := i + w
		if c != tokPunct {
			for j < len(s) {
				r2, w2 := utf8.DecodeRuneInString(s[j:])
				if classOf(r2) != c {
					break
				}
				j += w2
			}
		}
		toks = append(toks, s[i:j])
		i = j
	}
	return toks
}

// lineSpans computes intra-line spans for a modified line pair: left spans are
// equal|remove, right spans are equal|add. With ignoreWS, whitespace runs
// compare equal to each other.
func lineSpans(left, right string, ignoreWS bool) ([]Span, []Span) {
	if len(left) > maxSpanLine || len(right) > maxSpanLine {
		return wholeSpan(OpRemove, left), wholeSpan(OpAdd, right)
	}
	ta, tb := tokenize(left), tokenize(right)
	ids := make(map[string]int)
	key := func(t string) int {
		if r, _ := utf8.DecodeRuneInString(t); ignoreWS && classOf(r) == tokSpace {
			t = " "
		}
		id, ok := ids[t]
		if !ok {
			id = len(ids)
			ids[t] = id
		}
		return id
	}
	ka := make([]int, len(ta))
	for i, t := range ta {
		ka[i] = key(t)
	}
	kb := make([]int, len(tb))
	for i, t := range tb {
		kb[i] = key(t)
	}
	script, _ := diffInts(ka, kb, DefaultMaxCost)
	var ls, rs []Span
	for _, e := range script {
		switch e.op {
		case '=':
			ls = appendSpan(ls, OpEqual, ta[e.a])
			rs = appendSpan(rs, OpEqual, tb[e.b])
		case '-':
			ls = appendSpan(ls, OpRemove, ta[e.a])
		default:
			rs = appendSpan(rs, OpAdd, tb[e.b])
		}
	}
	return ls, rs
}

func wholeSpan(op Op, s string) []Span {
	if s == "" {
		return nil
	}
	return []Span{{op, s}}
}

// appendSpan appends text, merging with the previous span of the same op.
func appendSpan(spans []Span, op Op, text string) []Span {
	if n := len(spans); n > 0 && spans[n-1].Op == op {
		spans[n-1].Text += text
		return spans
	}
	return append(spans, Span{op, text})
}
