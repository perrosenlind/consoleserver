package diff

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func errCode(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func TestSplitLines(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"\n", []string{""}},
		{"a", []string{"a"}},
		{"a\n", []string{"a"}},
		{"a\nb", []string{"a", "b"}},
		{"a\r\nb\r\n", []string{"a", "b"}},
		{"a\n\nb\n", []string{"a", "", "b"}},
		{"a\r\r\n", []string{"a\r"}},
	}
	for _, tt := range tests {
		if got := SplitLines(tt.in); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("SplitLines(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestStatsChanges(t *testing.T) {
	s := Stats{Equal: 9, Added: 1, Removed: 2, Modified: 3, Ignored: 4}
	if s.Changes() != 6 {
		t.Fatal(s.Changes())
	}
}

func TestCompareBasic(t *testing.T) {
	tests := []struct {
		name      string
		l, r      string
		opt       Options
		ops       []Op
		stats     Stats
		identical bool
	}{
		{name: "both empty", identical: true, ops: []Op{}},
		{name: "identical", l: "a\nb\n", r: "a\nb", ops: []Op{OpEqual, OpEqual}, stats: Stats{Equal: 2}, identical: true},
		{name: "add", l: "a\n", r: "a\nb\n", ops: []Op{OpEqual, OpAdd}, stats: Stats{Equal: 1, Added: 1}},
		{name: "remove", l: "a\nb\n", r: "b\n", ops: []Op{OpRemove, OpEqual}, stats: Stats{Equal: 1, Removed: 1}},
		{name: "modify", l: "a\nb\nc\n", r: "a\nB\nc\n", ops: []Op{OpEqual, OpModify, OpEqual}, stats: Stats{Equal: 2, Modified: 1}},
		{name: "modify plus extra remove", l: "x\ny\nz\n", r: "q\n", ops: []Op{OpModify, OpRemove, OpRemove}, stats: Stats{Modified: 1, Removed: 2}},
		{name: "modify plus extra add", l: "x\n", r: "p\nq\n", ops: []Op{OpModify, OpAdd}, stats: Stats{Modified: 1, Added: 1}},
		{name: "whitespace differs", l: "set a  1\n", r: " set a 1 \n", ops: []Op{OpModify}, stats: Stats{Modified: 1}},
		{name: "ignore whitespace", l: "set a  1\n", r: " set a 1 \n", opt: Options{IgnoreWhitespace: true},
			ops: []Op{OpEqual}, stats: Stats{Equal: 1}, identical: true},
		{name: "crlf vs lf", l: "a\r\nb\r\n", r: "a\nb\n", ops: []Op{OpEqual, OpEqual}, stats: Stats{Equal: 2}, identical: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := Compare(tt.l, tt.r, tt.opt)
			if err != nil {
				t.Fatal(err)
			}
			ops := []Op{}
			for _, r := range res.Rows {
				ops = append(ops, r.Op)
			}
			if !reflect.DeepEqual(ops, tt.ops) {
				t.Fatalf("ops = %v, want %v", ops, tt.ops)
			}
			if res.Stats != tt.stats {
				t.Fatalf("stats = %+v, want %+v", res.Stats, tt.stats)
			}
			if res.Identical != tt.identical {
				t.Fatalf("identical = %v", res.Identical)
			}
		})
	}
}

func TestCompareRowNumbersAndText(t *testing.T) {
	res, err := Compare("a\nb\n", "a\nc\nd\n", Options{LeftLabel: "L", RightLabel: "R"})
	if err != nil {
		t.Fatal(err)
	}
	want := []Row{
		{Op: OpEqual, LeftNo: 1, RightNo: 1, Left: "a", Right: "a"},
		{Op: OpModify, LeftNo: 2, RightNo: 2, Left: "b", Right: "c",
			LeftSpans: []Span{{OpRemove, "b"}}, RightSpans: []Span{{OpAdd, "c"}}},
		{Op: OpAdd, RightNo: 3, Right: "d"},
	}
	if !reflect.DeepEqual(res.Rows, want) {
		t.Fatalf("rows = %+v", res.Rows)
	}
	if res.LeftLabel != "L" || res.RightLabel != "R" {
		t.Fatal("labels not propagated")
	}
}

func TestCompareFortiGateFixture(t *testing.T) {
	a, b := fixture(t, "fortigate-a.conf"), fixture(t, "fortigate-b.conf")

	res, err := Compare(a, b, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if want := (Stats{Equal: 24, Modified: 5, Added: 5}); res.Stats != want {
		t.Fatalf("raw stats = %+v, want %+v", res.Stats, want)
	}

	res, err = Compare(a, b, Options{IgnoreComments: true, Vendor: "fortigate"})
	if err != nil {
		t.Fatal(err)
	}
	if want := (Stats{Equal: 23, Modified: 2, Added: 5, Ignored: 7}); res.Stats != want {
		t.Fatalf("ignore-comments stats = %+v, want %+v", res.Stats, want)
	}
	// Ignored rows come first and keep their original line numbers.
	for i := 0; i < 7; i++ {
		if !res.Rows[i].Ignored {
			t.Fatalf("row %d not ignored: %+v", i, res.Rows[i])
		}
	}
	var hostname *Row
	for i := range res.Rows {
		if res.Rows[i].Op == OpModify && strings.Contains(res.Rows[i].Left, "hostname") {
			hostname = &res.Rows[i]
		}
	}
	if hostname == nil {
		t.Fatal("hostname modify row missing")
	}
	if hostname.LeftNo != 7 || hostname.RightNo != 7 {
		t.Fatalf("hostname line numbers %d/%d", hostname.LeftNo, hostname.RightNo)
	}
	wantL := []Span{{OpEqual, `    set hostname "FGT-LAB-`}, {OpRemove, "A"}, {OpEqual, `"`}}
	wantR := []Span{{OpEqual, `    set hostname "FGT-LAB-`}, {OpAdd, "B"}, {OpEqual, `"`}}
	if !reflect.DeepEqual(hostname.LeftSpans, wantL) || !reflect.DeepEqual(hostname.RightSpans, wantR) {
		t.Fatalf("spans L=%+v R=%+v", hostname.LeftSpans, hostname.RightSpans)
	}
}

func TestCompareCiscoFixture(t *testing.T) {
	a, b := fixture(t, "cisco-a.cfg"), fixture(t, "cisco-b.cfg")
	tests := []struct {
		name string
		opt  Options
		want Stats
	}{
		{"exact", Options{}, Stats{Equal: 14, Modified: 4}},
		{"ignore ws", Options{IgnoreWhitespace: true}, Stats{Equal: 15, Modified: 3}},
		{"ignore ws+comments", Options{IgnoreWhitespace: true, IgnoreComments: true, Vendor: "ios"},
			Stats{Equal: 9, Modified: 2, Ignored: 8}},
		{"custom pattern only", Options{IgnoreComments: true, CommentPatterns: []string{`^! Last configuration change`}},
			Stats{Equal: 14, Modified: 3, Ignored: 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := Compare(a, b, tt.opt)
			if err != nil {
				t.Fatal(err)
			}
			if res.Stats != tt.want {
				t.Fatalf("stats = %+v, want %+v", res.Stats, tt.want)
			}
		})
	}
}

func TestCompareIgnoredOrdering(t *testing.T) {
	// Comment between two removed lines stays in position; equal comments pair.
	res, err := Compare("x\n# c\ny\n# same\n", "z\n# same\n", Options{IgnoreComments: true})
	if err != nil {
		t.Fatal(err)
	}
	type rr struct {
		op      Op
		l, r    int
		ignored bool
	}
	var got []rr
	for _, r := range res.Rows {
		got = append(got, rr{r.Op, r.LeftNo, r.RightNo, r.Ignored})
	}
	want := []rr{
		{OpModify, 1, 1, false},
		{OpRemove, 2, 0, true},
		{OpRemove, 3, 0, false},
		{OpEqual, 4, 2, true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestCompareErrors(t *testing.T) {
	big := strings.Repeat("x", 11)
	tests := []struct {
		name string
		l, r string
		opt  Options
		code contracts.ErrorCode
	}{
		{"left too big", big, "", Options{MaxBytes: 10}, contracts.ErrResourceLimit},
		{"right too big", "", big, Options{MaxBytes: 10}, contracts.ErrResourceLimit},
		{"left too many lines", "a\nb\nc", "", Options{MaxLines: 2}, contracts.ErrResourceLimit},
		{"right too many lines", "", "a\nb\nc\n", Options{MaxLines: 2}, contracts.ErrResourceLimit},
		{"unknown vendor", "a", "b", Options{IgnoreComments: true, Vendor: "nope"}, contracts.ErrInvalid},
		{"bad regex", "a", "b", Options{IgnoreComments: true, CommentPatterns: []string{"("}}, contracts.ErrInvalid},
		{"too many patterns", "a", "b", Options{IgnoreComments: true, CommentPatterns: make([]string, maxPatterns+1)}, contracts.ErrInvalid},
		{"pattern too long", "a", "b", Options{IgnoreComments: true, CommentPatterns: []string{strings.Repeat("a", 1025)}}, contracts.ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Compare(tt.l, tt.r, tt.opt)
			if errCode(err) != tt.code {
				t.Fatalf("err = %v, want code %s", err, tt.code)
			}
		})
	}
	// Exactly at the limits is fine.
	if _, err := Compare("a\nb\n", "a\nb", Options{MaxLines: 2, MaxBytes: 4}); err != nil {
		t.Fatalf("at-limit input rejected: %v", err)
	}
}

func TestCompareApproximate(t *testing.T) {
	var a, b strings.Builder
	for i := 0; i < 400; i++ {
		a.WriteString(strings.Repeat("a", i%7) + "\n")
		b.WriteString(strings.Repeat("a", (i*3)%5) + "\n")
	}
	res, err := Compare(a.String(), b.String(), Options{MaxCost: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Approximate {
		t.Fatal("expected approximate")
	}
	exact, err := Compare(a.String(), b.String(), Options{MaxCost: -1})
	if err != nil {
		t.Fatal(err)
	}
	if exact.Approximate {
		t.Fatal("unlimited cost must be exact")
	}
	if exact.Stats.Equal < res.Stats.Equal {
		t.Fatalf("exact diff has fewer equal lines (%d) than approximate (%d)", exact.Stats.Equal, res.Stats.Equal)
	}
}

func TestCompareSpanRowLimit(t *testing.T) {
	var a, b strings.Builder
	for i := 0; i < maxSpanRows+2; i++ {
		a.WriteString("l\n")
		b.WriteString("r\n")
	}
	res, err := Compare(a.String(), b.String(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	last := res.Rows[len(res.Rows)-1]
	if last.Op != OpModify || !reflect.DeepEqual(last.LeftSpans, []Span{{OpRemove, "l"}}) ||
		!reflect.DeepEqual(last.RightSpans, []Span{{OpAdd, "r"}}) {
		t.Fatalf("last row = %+v", last)
	}
}

func TestPairRows(t *testing.T) {
	in := []rawRow{
		{op: OpEqual, a: 0, b: 0},
		{op: OpRemove, a: 1, b: -1},
		{op: OpRemove, a: 2, b: -1},
		{op: OpAdd, a: -1, b: 1},
		{op: OpEqual, a: 3, b: 2},
		{op: OpAdd, a: -1, b: 3},
		{op: OpAdd, a: -1, b: 4},
	}
	want := []rawRow{
		{op: OpEqual, a: 0, b: 0},
		{op: OpModify, a: 1, b: 1},
		{op: OpRemove, a: 2, b: -1},
		{op: OpEqual, a: 3, b: 2},
		{op: OpAdd, a: -1, b: 3},
		{op: OpAdd, a: -1, b: 4},
	}
	if got := pairRows(in); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	if got := pairRows(nil); len(got) != 0 {
		t.Fatal("nil input")
	}
	// Defensive branch: an unknown op does not loop forever.
	if got := pairRows([]rawRow{{op: "weird"}}); len(got) != 1 {
		t.Fatalf("got %+v", got)
	}
}

func TestCountStats(t *testing.T) {
	rows := []rawRow{{op: OpEqual}, {op: OpAdd}, {op: OpRemove}, {op: OpModify}, {op: OpAdd, ignored: true}}
	if got := countStats(rows); got != (Stats{1, 1, 1, 1, 1}) {
		t.Fatalf("%+v", got)
	}
}

func TestWithDefaults(t *testing.T) {
	o := Options{}.withDefaults()
	if o.MaxBytes != DefaultMaxBytes || o.MaxLines != DefaultMaxLines || o.MaxCost != DefaultMaxCost {
		t.Fatalf("%+v", o)
	}
	o = Options{MaxBytes: 1, MaxLines: 2, MaxCost: -1}.withDefaults()
	if o.MaxBytes != 1 || o.MaxLines != 2 || o.MaxCost != -1 {
		t.Fatalf("%+v", o)
	}
}
