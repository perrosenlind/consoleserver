package vendor

import (
	"strings"
	"testing"
)

func texts(s []Suggestion) []string {
	out := make([]string, len(s))
	for i, x := range s {
		out[i] = x.Text
	}
	return out
}

func TestCompleteAcme(t *testing.T) {
	r := acmeRegistry(t)
	cases := []struct {
		platform, line string
		want           []string
		start          int
	}{
		{"", "", []string{"reload", "set", "show", "snoop"}, 0},
		{"", "s", []string{"set", "show", "snoop"}, 0},
		{"", "SH", []string{"show"}, 0},
		{"", "show ", []string{"interface", "ip", "version"}, 5},
		{"", "show i", []string{"interface", "ip"}, 5},
		{"", "sh ip ", []string{"bgp", "route"}, 6},     // unique abbreviation
		{"", "sh  ip  b", []string{"bgp"}, 8},           // extra spaces
		{"", "show interface ", []string{"{name}"}, 15}, // parameter placeholder
		{"", "snoop eth0", []string{"{interface}"}, 6},  // typed value for a parameter
		{"sw", "show ", []string{"interface", "version"}, 5},
		{"sw", "set ", []string{"vlan"}, 4},
		{"rx", "set ", nil, 0},
		{"unknown-platform", "show ip ", []string{"bgp", "route"}, 8}, // falls back to all
		{"", "s ", nil, 0},                                            // ambiguous abbreviation
		{"", "bogus ", nil, 0},                                        // unknown command
		{"", "show version ", nil, 0},                                 // complete command, nothing further
		{"", `snoop "my if" `, nil, 0},
	}
	for _, c := range cases {
		got := r.Complete("acme", c.platform, c.line)
		if strings.Join(texts(got), ",") != strings.Join(c.want, ",") {
			t.Errorf("Complete(%q, %q) = %v, want %v", c.platform, c.line, texts(got), c.want)
			continue
		}
		for _, s := range got {
			if s.Start != c.start {
				t.Errorf("Complete(%q): start %d, want %d", c.line, s.Start, c.start)
			}
		}
	}
	got := r.Complete("acme", "", "show v")
	if len(got) != 1 || !got[0].Complete || got[0].Description != "Show software version" || got[0].Template != "show version" {
		t.Fatalf("terminal suggestion: %+v", got)
	}
	got = r.Complete("acme", "", "show interface ")
	if !got[0].Param || got[0].Complete != true {
		t.Fatalf("param suggestion: %+v", got)
	}
	got = r.Complete("acme", "", "sh")
	if got[0].Complete || got[0].Template == "" {
		t.Fatalf("intermediate suggestion should carry an example: %+v", got)
	}
	if r.Complete("nope", "", "show") != nil {
		t.Fatal("unknown vendor")
	}
}

func TestCompleteLimit(t *testing.T) {
	p := &Profile{ID: "big", Platforms: []Platform{{ID: "x"}}}
	for i := 0; i < 40; i++ {
		p.CLI.Commands = append(p.CLI.Commands, Command{Template: "show item" + string(rune('a'+i%26)) + string(rune('a'+i/26))})
	}
	p.CLI.Commands = append(p.CLI.Commands, Command{Template: "show {thing}"})
	tries := buildTries([]*Profile{p})
	r := &Registry{tries: tries}
	if got := r.Complete("big", "", "show "); len(got) != maxSuggestions {
		t.Fatalf("got %d suggestions", len(got))
	}
	if got := r.Complete("big", "", "show zz"); len(got) != 1 || !got[0].Param {
		t.Fatalf("param fallback: %+v", got)
	}
}

func TestNextToken(t *testing.T) {
	cases := []struct {
		s          string
		pos        int
		start, end int
		ok         bool
	}{
		{"", 0, 0, 0, false},
		{"   ", 0, 0, 0, false},
		{"ab cd", 0, 0, 2, true},
		{"ab cd", 2, 3, 5, true},
		{`x "a b" y`, 1, 2, 7, true},
		{`x "unterminated`, 1, 2, 15, true},
		{"\tab", 0, 1, 3, true},
	}
	for _, c := range cases {
		s, e, ok := nextToken(c.s, c.pos)
		if s != c.start || e != c.end || ok != c.ok {
			t.Errorf("nextToken(%q,%d) = %d,%d,%v want %d,%d,%v", c.s, c.pos, s, e, ok, c.start, c.end, c.ok)
		}
	}
}

func TestFoldHelpers(t *testing.T) {
	if cmpFold("abc", "ABC") != 0 || cmpFold("abc", "abd") >= 0 || cmpFold("abd", "abc") <= 0 ||
		cmpFold("ab", "abc") >= 0 || cmpFold("abc", "ab") <= 0 {
		t.Fatal("cmpFold")
	}
	if !equalFold("show", "SHOW") || equalFold("show", "sho") {
		t.Fatal("equalFold")
	}
	if !hasPrefixFold("show", "SH") || hasPrefixFold("sh", "show") {
		t.Fatal("hasPrefixFold")
	}
	if lowerByte('Q') != 'q' || lowerByte('1') != '1' {
		t.Fatal("lowerByte")
	}
}

func TestTrieInsertEdgeCases(t *testing.T) {
	root := &trieNode{}
	root.insert(&Command{Template: ""}) // empty template is ignored
	if root.cmd != nil || len(root.kids) != 0 {
		t.Fatal("empty template inserted")
	}
	a := &Command{Template: "show x", Description: "first"}
	b := &Command{Template: "SHOW x", Description: "second"}
	root.insert(a)
	root.insert(b)
	if len(root.kids) != 1 || root.kids[0].kids[0].cmd != a {
		t.Fatal("case-insensitive merge / first command wins")
	}
}

func TestCompleteBuiltin(t *testing.T) {
	r := builtin(t)
	got := r.Complete("fortinet", "fortigate", "diag sn")
	if len(got) != 1 || got[0].Text != "sniffer" {
		t.Fatalf("fortinet: %+v", got)
	}
	got = r.Complete("cisco", "ios", "sh ip bgp ")
	found := false
	for _, s := range got {
		found = found || s.Text == "summary"
	}
	if !found {
		t.Fatalf("cisco: %v", texts(got))
	}
}

func BenchmarkComplete(b *testing.B) {
	r := builtin(b)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = r.Complete("cisco", "ios", "sh ip int")
	}
}

func TestCompleteAllocs(t *testing.T) {
	r := builtin(t)
	allocs := testing.AllocsPerRun(100, func() { _ = r.Complete("cisco", "ios", "sh ip int") })
	if allocs > 1 {
		t.Fatalf("Complete allocates %.1f times per call, want <= 1", allocs)
	}
}
