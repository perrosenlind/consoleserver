package vendor

import (
	"strings"
	"testing"
)

func baseProfile() *Profile {
	return &Profile{
		ID:        "t",
		Name:      "T",
		Platforms: []Platform{{ID: "a", Name: "A"}},
	}
}

func TestCompileProfileErrors(t *testing.T) {
	cases := []struct {
		name string
		mod  func(p *Profile)
		want string
	}{
		{"dup platform", func(p *Profile) { p.Platforms = append(p.Platforms, Platform{ID: "a"}) }, "duplicate platform"},
		{"bad line_erase", func(p *Profile) { p.LineErase = "ctrl-x" }, "line_erase: unknown mode"},
		{"dup rule id", func(p *Profile) {
			p.Fingerprint.Rules = []MatchRule{{ID: "x", Pattern: "a", Weight: 1}, {ID: "x", Pattern: "b", Weight: 1}}
		}, "duplicate id"},
		{"bad regex", func(p *Profile) { p.Fingerprint.Rules = []MatchRule{{ID: "x", Pattern: "(", Weight: 1}} }, "missing closing"},
		{"unknown capture", func(p *Profile) {
			p.Fingerprint.Rules = []MatchRule{{ID: "x", Pattern: "(?P<user>a)", Weight: 1}}
		}, "unknown named capture"},
		{"unknown rule platform", func(p *Profile) {
			p.Fingerprint.Rules = []MatchRule{{ID: "x", Pattern: "a", Weight: 1, Platform: "zz"}}
		}, "unknown platform"},
		{"unknown set field", func(p *Profile) {
			p.Fingerprint.Rules = []MatchRule{{ID: "x", Pattern: "a", Weight: 1, Set: map[string]string{"color": "red"}}}
		}, "unknown set field"},
		{"unknown set platform", func(p *Profile) {
			p.Fingerprint.Rules = []MatchRule{{ID: "x", Pattern: "a", Weight: 1, Set: map[string]string{"platform": "zz"}}}
		}, "set platform"},
		{"unknown map field", func(p *Profile) {
			p.Fingerprint.Rules = []MatchRule{{ID: "x", Pattern: "a", Weight: 1, Map: map[string]map[string]string{"color": {}}}}
		}, "unknown map field"},
		{"unknown map platform", func(p *Profile) {
			p.Fingerprint.Rules = []MatchRule{{ID: "x", Pattern: "a", Weight: 1, Map: map[string]map[string]string{"platform": {"k": "zz"}}}}
		}, "map platform"},
		{"too many rules", func(p *Profile) { p.Fingerprint.Rules = make([]MatchRule, maxRules+1) }, "too many fingerprint rules"},
		{"dup probe", func(p *Profile) { p.Fingerprint.Probes = []Probe{{ID: "p"}, {ID: "p"}} }, "probe p: duplicate"},
		{"probe platform", func(p *Profile) { p.Fingerprint.Probes = []Probe{{ID: "p", Platforms: []string{"zz"}}} }, "probe p: unknown platform"},
		{"too many commands", func(p *Profile) { p.CLI.Commands = make([]Command, maxCommands+1) }, "too many commands"},
		{"empty command", func(p *Profile) { p.CLI.Commands = []Command{{Template: " "}} }, "empty template"},
		{"dup command", func(p *Profile) { p.CLI.Commands = []Command{{Template: "show x"}, {Template: "show  x"}} }, "duplicate id"},
		{"unclosed brace", func(p *Profile) { p.CLI.Commands = []Command{{Template: "show {x"}} }, "unclosed"},
		{"nested brace", func(p *Profile) { p.CLI.Commands = []Command{{Template: "show {{x}}"}} }, "nested"},
		{"unbalanced brace", func(p *Profile) { p.CLI.Commands = []Command{{Template: "show x}"}} }, "unbalanced"},
		{"command platform", func(p *Profile) { p.CLI.Commands = []Command{{Template: "x", Platforms: []string{"zz"}}} }, "unknown platform"},
		{"dup risk", func(p *Profile) { p.Risk.Risk = []RiskDef{{ID: "r", Pattern: "a"}, {ID: "r", Pattern: "b"}} }, "risk r: duplicate"},
		{"risk platform", func(p *Profile) { p.Risk.Risk = []RiskDef{{ID: "r", Pattern: "a", Platforms: []string{"zz"}}} }, "unknown platform"},
		{"risk regex", func(p *Profile) { p.Risk.Risk = []RiskDef{{ID: "r", Pattern: "("}} }, "risk r"},
		{"risk match", func(p *Profile) { p.Risk.Risk = []RiskDef{{ID: "r", Pattern: "^a", Match: []string{"b"}}} }, "should match"},
		{"risk nomatch", func(p *Profile) { p.Risk.Risk = []RiskDef{{ID: "r", Pattern: "^a", NoMatch: []string{"a"}}} }, "should not match"},
		{"dup redaction", func(p *Profile) {
			p.Risk.Redaction = []RedactionDef{{ID: "r", Pattern: "a"}, {ID: "r", Pattern: "a"}}
		}, "redaction r: duplicate"},
		{"redaction regex", func(p *Profile) { p.Risk.Redaction = []RedactionDef{{ID: "r", Pattern: "["}} }, "redaction r"},
		{"redaction match", func(p *Profile) {
			p.Risk.Redaction = []RedactionDef{{ID: "r", Pattern: "pw (\\S+)", Match: []string{"nothing"}}}
		}, "should match"},
		{"redaction empty group", func(p *Profile) {
			p.Risk.Redaction = []RedactionDef{{ID: "r", Pattern: "pw(\\S*)", Match: []string{"pw"}}}
		}, "capture group 1 is empty"},
		{"redaction nomatch", func(p *Profile) {
			p.Risk.Redaction = []RedactionDef{{ID: "r", Pattern: "pw", NoMatch: []string{"pw"}}}
		}, "should not match"},
		{"highlight", func(p *Profile) { p.Highlight.Rules = []HighlightRule{{Class: "ip", Pattern: "(?i)x"}} }, "not JavaScript-portable"},
		{"dup capture", func(p *Profile) {
			p.Capture.Procedures = []CaptureProcedure{{ID: "c", Deploy: Deploy{Strategy: DeployPaste}}, {ID: "c", Deploy: Deploy{Strategy: DeployPaste}}}
		}, "capture c: duplicate"},
		{"capture platform", func(p *Profile) {
			p.Capture.Procedures = []CaptureProcedure{{ID: "c", Platforms: []string{"zz"}}}
		}, "unknown platform"},
		{"capture regex", func(p *Profile) { p.Capture.Procedures = []CaptureProcedure{{ID: "c", Prompt: "("}} }, "prompt"},
		{"capture commit", func(p *Profile) {
			p.Capture.Procedures = []CaptureProcedure{{ID: "c", Deploy: Deploy{Strategy: DeployCommit}}}
		}, "requires commit"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := baseProfile()
			c.mod(p)
			err := compileProfile(p)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want containing %q", err, c.want)
			}
		})
	}
}

func TestCompileProfileOK(t *testing.T) {
	p := baseProfile()
	p.Fingerprint.Rules = []MatchRule{{ID: "x", Pattern: "Ver (?P<version>\\S+)", Weight: 5, IgnoreCase: true,
		Set: map[string]string{"platform": "a", "model": "m"}, Map: map[string]map[string]string{"platform": {"q": "a"}, "version": {"1": "one"}}}}
	p.CLI.Commands = []Command{{Template: "show {x} now", Mode: ModeConfig, Risk: RiskHigh}}
	p.Risk.Redaction = []RedactionDef{{ID: "w", Pattern: "secret", Match: []string{"secret"}}}
	if err := compileProfile(p); err != nil {
		t.Fatal(err)
	}
	if p.Fingerprint.Rules[0].re == nil || !p.Fingerprint.Rules[0].re.MatchString("VER 1") {
		t.Fatal("ignore_case not applied")
	}
	if p.CLI.Commands[0].Mode != ModeConfig || p.CLI.Commands[0].Risk != RiskHigh {
		t.Fatal("explicit values overwritten")
	}
}

func TestCompileHighlight(t *testing.T) {
	cases := []struct {
		rule HighlightRule
		want string
	}{
		{HighlightRule{Class: "ip", Pattern: `\d+`}, ""},
		{HighlightRule{Class: "ip", Pattern: `abc`, Flags: "i"}, ""},
		{HighlightRule{Class: "bogus", Pattern: `x`}, "unknown class"},
		{HighlightRule{Class: "ip", Pattern: `x`, Flags: "g"}, "unsupported flags"},
		{HighlightRule{Class: "ip", Pattern: `(?P<n>x)`}, "not JavaScript-portable"},
		{HighlightRule{Class: "ip", Pattern: `\Ax`}, "not JavaScript-portable"},
		{HighlightRule{Class: "ip", Pattern: `[[:alpha:]]`}, "not JavaScript-portable"},
		{HighlightRule{Class: "ip", Pattern: `(`}, "missing closing"},
		{HighlightRule{Class: "ip", Pattern: `x*`}, "empty string"},
	}
	for _, c := range cases {
		err := compileHighlight(HighlightSpec{Rules: []HighlightRule{c.rule}}, "o")
		if c.want == "" {
			if err != nil {
				t.Errorf("%+v: %v", c.rule, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: err = %v, want %q", c.rule, err, c.want)
		}
	}
}

func TestCommandAppliesTo(t *testing.T) {
	c := Command{Platforms: []string{"a"}}
	if !c.AppliesTo("") || !c.AppliesTo("a") || c.AppliesTo("b") {
		t.Fatal("AppliesTo with platforms")
	}
	if !(&Command{}).AppliesTo("b") {
		t.Fatal("AppliesTo without platforms")
	}
	p := baseProfile()
	if !p.HasPlatform("a") || p.HasPlatform("b") {
		t.Fatal("HasPlatform")
	}
}

func TestBuiltinLineErase(t *testing.T) {
	r := builtin(t)
	for id, want := range map[string]string{"fortinet": "del", "cisco": "ctrl-u", "juniper": ""} {
		p, ok := r.Get(id)
		if !ok || p.LineErase != want {
			t.Errorf("%s: line_erase %q want %q", id, p.LineErase, want)
		}
	}
}
