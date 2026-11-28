package risk

import (
	"errors"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func rr(id, pattern, scope string, action contracts.RiskAction, srcs ...contracts.Source) Rule {
	return Rule{RiskRule: contracts.RiskRule{ID: id, Name: id, Pattern: pattern, Scope: scope, Action: action, Sources: srcs, Enabled: true}}
}

func gated(r Rule, window string) Rule {
	r.MaintenanceWindow = window
	return r
}

func TestVerdict(t *testing.T) {
	for v, s := range map[Verdict]string{Allow: "allow", NeedsApproval: "approval", Block: "block", 9: "verdict(9)"} {
		if v.String() != s {
			t.Errorf("%d: %q", v, v.String())
		}
	}
	for a, want := range map[contracts.RiskAction]Verdict{contracts.RiskAllow: Allow, contracts.RiskApproval: NeedsApproval, contracts.RiskBlock: Block} {
		if v, ok := verdictOf(a); !ok || v != want {
			t.Errorf("verdictOf(%s)", a)
		}
	}
	if _, ok := verdictOf("nope"); ok {
		t.Error("verdictOf(nope)")
	}
}

func TestScopes(t *testing.T) {
	tg := Target{Vendor: "Fortinet", Device: "d1", Profile: "p1"}
	tests := []struct {
		in      string
		applies bool
		str     string
		err     bool
	}{
		{"", true, "global", false},
		{"Global", true, "global", false},
		{"vendor:fortinet", true, "vendor:fortinet", false},
		{"vendor:CISCO", false, "vendor:cisco", false},
		{"device:d1", true, "device:d1", false},
		{"device:d2", false, "device:d2", false},
		{"profile:p1", true, "profile:p1", false},
		{"profile:p2", false, "profile:p2", false},
		{"device:", false, "", true},
		{"rack:1", false, "", true},
		{"nocolon", false, "", true},
	}
	for _, tt := range tests {
		sc, err := parseScope(tt.in)
		if (err != nil) != tt.err || (ParseScope(tt.in) != nil) != tt.err {
			t.Errorf("%q: err %v", tt.in, err)
			continue
		}
		if tt.err {
			continue
		}
		if sc.applies(tg) != tt.applies || sc.String() != tt.str {
			t.Errorf("%q: applies=%v str=%q", tt.in, sc.applies(tg), sc.String())
		}
	}
	for _, sc := range []scope{{level: levelVendor, id: "x"}, {level: levelDevice, id: "x"}, {level: levelProfile, id: "x"}} {
		if sc.applies(Target{}) {
			t.Errorf("%v applies to empty target", sc)
		}
	}
	if (scope{level: 42}).applies(tg) {
		t.Error("unknown level applies")
	}
}

func TestRuleFromContract(t *testing.T) {
	rs := RulesFromContract([]contracts.RiskRule{
		{ID: "a", Pattern: "action:config\\.apply"},
		{ID: "l", Pattern: "reboot"},
	})
	if rs[0].Kind != MatchAction || rs[0].Pattern != `config\.apply` || rs[1].Kind != MatchLine || rs[1].Pattern != "reboot" {
		t.Fatalf("%+v", rs)
	}
}

func TestCompilePolicyErrors(t *testing.T) {
	w := Window{ID: "w", Weekly: []WeeklySpan{{Days: []time.Weekday{1}, Start: "01:00", End: "02:00"}}}
	tests := []struct {
		name string
		p    Policy
	}{
		{"bad default", Policy{Default: 7}},
		{"bad window", Policy{Windows: []Window{{}}}},
		{"dup window", Policy{Windows: []Window{w, w}}},
		{"bad action", Policy{Rules: []Rule{rr("r", "x", "", "explode")}}},
		{"empty pattern", Policy{Rules: []Rule{rr("r", "", "", contracts.RiskBlock)}}},
		{"bad regex", Policy{Rules: []Rule{rr("r", "(", "", contracts.RiskBlock)}}},
		{"bad scope", Policy{Rules: []Rule{rr("r", "x", "rack:1", contracts.RiskBlock)}}},
		{"unknown window", Policy{Rules: []Rule{gated(rr("r", "x", "", contracts.RiskAllow), "nope")}}},
		{"preauth empty", Policy{PreAuth: []PreAuthorization{{ID: "p", Enabled: true}}}},
		{"preauth bad glob", Policy{PreAuth: []PreAuthorization{{ID: "p", Enabled: true, Actions: []string{"["}}}}},
		{"preauth bad scope", Policy{PreAuth: []PreAuthorization{{ID: "p", Enabled: true, RuleIDs: []string{"r"}, Scope: "x:"}}}},
		{"preauth unknown window", Policy{PreAuth: []PreAuthorization{{ID: "p", Enabled: true, RuleIDs: []string{"r"}, Window: "nope"}}}},
	}
	for _, tt := range tests {
		if _, err := NewEngine(tt.p, nil); err == nil {
			t.Errorf("%s: expected error", tt.name)
		}
	}
	// Disabled entries are not validated.
	_, err := NewEngine(Policy{
		Rules:   []Rule{{RiskRule: contracts.RiskRule{ID: "off", Pattern: "(", Enabled: false}}},
		PreAuth: []PreAuthorization{{ID: "off"}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
}

func TestSetPolicyKeepsOldOnError(t *testing.T) {
	e, err := NewEngine(Policy{Rules: []Rule{rr("b", "reboot", "", contracts.RiskBlock)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SetPolicy(Policy{Rules: []Rule{rr("x", "(", "", contracts.RiskBlock)}}); err == nil {
		t.Fatal("expected error")
	}
	if d := e.Evaluate(Input{Text: "reboot"}); d.Verdict != Block {
		t.Fatalf("old policy lost: %+v", d)
	}
	if e.Now().IsZero() {
		t.Fatal("Now")
	}
}

// Rule precedence table (§43): most specific scope wins; within a scope
// block > approval > allow; per-source applicability.
func TestPrecedence(t *testing.T) {
	tg := Target{Vendor: "fortinet", Device: "fgt1", Profile: "lab"}
	web := contracts.Principal{Source: contracts.SourceWeb, ClientID: "c1"}
	wf := contracts.Principal{Source: contracts.SourceWorkflow, ClientID: "workflow:nightly"}
	tests := []struct {
		name   string
		rules  []Rule
		p      contracts.Principal
		t      Target
		text   string
		def    Verdict
		want   Verdict
		ruleID string
	}{
		{"no rules", nil, web, tg, "reboot", Allow, Allow, ""},
		{"no match default block", []Rule{rr("b", "erase", "", contracts.RiskBlock)}, web, tg, "show", Block, Block, ""},
		{"global block", []Rule{rr("b", "reboot", "", contracts.RiskBlock)}, web, tg, "execute reboot", Allow, Block, "b"},
		{"block beats approval same scope", []Rule{
			rr("a", "reboot", "", contracts.RiskApproval), rr("b", "reboot", "", contracts.RiskBlock)}, web, tg, "reboot", Allow, Block, "b"},
		{"approval beats allow same scope", []Rule{
			rr("ok", "reboot", "", contracts.RiskAllow), rr("a", "reboot", "", contracts.RiskApproval)}, web, tg, "reboot", Allow, NeedsApproval, "a"},
		{"tie goes to first listed", []Rule{
			rr("a1", "reboot", "", contracts.RiskApproval), rr("a2", "reb", "", contracts.RiskApproval)}, web, tg, "reboot", Allow, NeedsApproval, "a1"},
		{"vendor beats global", []Rule{
			rr("g", "reboot", "", contracts.RiskBlock), rr("v", "reboot", "vendor:fortinet", contracts.RiskApproval)}, web, tg, "reboot", Allow, NeedsApproval, "v"},
		{"profile beats vendor", []Rule{
			rr("v", "reboot", "vendor:fortinet", contracts.RiskBlock), rr("p", "reboot", "profile:lab", contracts.RiskApproval)}, web, tg, "reboot", Allow, NeedsApproval, "p"},
		{"device beats profile", []Rule{
			rr("p", "reboot", "profile:lab", contracts.RiskBlock), rr("d", "reboot", "device:fgt1", contracts.RiskAllow)}, web, tg, "reboot", Allow, Allow, "d"},
		{"explicit device allow for automation overrides global block", []Rule{
			rr("g", "factoryreset", "", contracts.RiskBlock),
			rr("d", "factoryreset", "device:fgt1", contracts.RiskAllow, contracts.SourceWorkflow)}, wf, tg, "execute factoryreset", Allow, Allow, "d"},
		{"automation allow does not apply to WEB", []Rule{
			rr("g", "factoryreset", "", contracts.RiskBlock),
			rr("d", "factoryreset", "device:fgt1", contracts.RiskAllow, contracts.SourceWorkflow)}, web, tg, "execute factoryreset", Allow, Block, "g"},
		{"vendor rule ignored for other vendor", []Rule{
			rr("v", "reload", "vendor:cisco", contracts.RiskBlock)}, web, tg, "reload", Allow, Allow, ""},
		{"device rule ignored for other device", []Rule{
			rr("g", "reboot", "", contracts.RiskApproval), rr("d", "reboot", "device:other", contracts.RiskAllow)}, web, tg, "reboot", Allow, NeedsApproval, "g"},
		{"source-limited rule", []Rule{
			rr("m", "reboot", "", contracts.RiskBlock, contracts.SourceMCP)}, web, tg, "reboot", Allow, Allow, ""},
		{"action rule does not match lines", []Rule{
			{RiskRule: contracts.RiskRule{ID: "a", Pattern: "reboot", Action: contracts.RiskBlock, Enabled: true}, Kind: MatchAction}}, web, tg, "reboot", Allow, Allow, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, err := NewEngine(Policy{Rules: tt.rules, Default: tt.def}, nil)
			if err != nil {
				t.Fatal(err)
			}
			d := e.Evaluate(Input{Kind: MatchLine, Text: tt.text, Principal: tt.p, Target: tt.t})
			if d.Verdict != tt.want || d.RuleID != tt.ruleID {
				t.Fatalf("got %v rule %q (%s)", d.Verdict, d.RuleID, d.Reason)
			}
			if d.Reason == "" {
				t.Fatal("empty reason")
			}
		})
	}
}

func TestMaintenanceWindowGating(t *testing.T) {
	// Window open Saturdays 22:00-06:00 UTC. 2026-11-28 is a Saturday.
	win := Window{ID: "mw", Weekly: []WeeklySpan{{Days: []time.Weekday{time.Saturday}, Start: "22:00", End: "06:00"}}}
	inside := time.Date(2026, 11, 28, 23, 0, 0, 0, time.UTC)
	outside := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	wf := contracts.Principal{Source: contracts.SourceWorkflow, ClientID: "workflow:nightly-upgrade"}
	web := contracts.Principal{Source: contracts.SourceWeb, ClientID: "c1"}
	tests := []struct {
		name  string
		rules []Rule
		p     contracts.Principal
		at    time.Time
		want  Verdict
		pre   string
	}{
		{"gated allow converts approval inside window", []Rule{
			rr("a", "reboot", "", contracts.RiskApproval),
			gated(rr("pre", "reboot", "", contracts.RiskAllow, contracts.SourceWorkflow), "mw")}, wf, inside, Allow, "pre"},
		{"reverts outside window", []Rule{
			rr("a", "reboot", "", contracts.RiskApproval),
			gated(rr("pre", "reboot", "", contracts.RiskAllow, contracts.SourceWorkflow), "mw")}, wf, outside, NeedsApproval, ""},
		{"gated allow is source limited", []Rule{
			rr("a", "reboot", "", contracts.RiskApproval),
			gated(rr("pre", "reboot", "", contracts.RiskAllow, contracts.SourceWorkflow), "mw")}, web, inside, NeedsApproval, ""},
		{"gated allow never beats block", []Rule{
			rr("b", "reboot", "", contracts.RiskBlock),
			gated(rr("pre", "reboot", "", contracts.RiskAllow), "mw")}, wf, inside, Block, ""},
		{"gated allow never beats block even when more specific", []Rule{
			rr("b", "reboot", "", contracts.RiskBlock),
			gated(rr("pre", "reboot", "device:d1", contracts.RiskAllow), "mw")}, wf, inside, Block, ""},
		{"less specific gated allow does not beat vendor approval", []Rule{
			rr("a", "reboot", "vendor:fortinet", contracts.RiskApproval),
			gated(rr("pre", "reboot", "", contracts.RiskAllow), "mw")}, wf, inside, NeedsApproval, ""},
		{"more specific gated allow beats vendor approval", []Rule{
			rr("a", "reboot", "vendor:fortinet", contracts.RiskApproval),
			gated(rr("pre", "reboot", "device:d1", contracts.RiskAllow), "mw")}, wf, inside, Allow, "pre"},
		{"window-gated block (change freeze) only inside", []Rule{
			gated(rr("freeze", "config", "", contracts.RiskBlock), "mw")}, web, outside, Allow, ""},
		{"window-gated block inside", []Rule{
			gated(rr("freeze", "reboot", "", contracts.RiskBlock), "mw")}, web, inside, Block, ""},
		{"gated allow alone reports pre-authorization", []Rule{
			gated(rr("pre", "reboot", "", contracts.RiskAllow), "mw")}, web, inside, Allow, "pre"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, err := NewEngine(Policy{Rules: tt.rules, Windows: []Window{win}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			d := e.Evaluate(Input{Kind: MatchLine, Text: "execute reboot config", Principal: tt.p, Target: Target{Vendor: "fortinet", Device: "d1"}, At: tt.at})
			if d.Verdict != tt.want || d.PreAuthID != tt.pre {
				t.Fatalf("got %v pre=%q (%s)", d.Verdict, d.PreAuthID, d.Reason)
			}
		})
	}
	// default block is not overridden by a gated allow
	e, _ := NewEngine(Policy{Rules: []Rule{gated(rr("pre", "reboot", "", contracts.RiskAllow), "mw")}, Windows: []Window{win}, Default: Block}, nil)
	if d := e.Evaluate(Input{Text: "reboot", At: inside}); d.Verdict != Block {
		t.Fatalf("default block: %+v", d)
	}
}

func TestPreAuthorization(t *testing.T) {
	win := Window{ID: "mw", OneOff: []Span{{Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}}}
	inWin := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	outWin := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	rules := []Rule{
		rr("appr", "reboot", "", contracts.RiskApproval),
		rr("blk", "erase", "", contracts.RiskBlock),
		{RiskRule: contracts.RiskRule{ID: "act", Pattern: `^network\.nat\.`, Action: contracts.RiskApproval, Enabled: true}, Kind: MatchAction},
	}
	wf := contracts.Principal{Source: contracts.SourceWorkflow, ClientID: "workflow:nightly-1", Name: "anonymous"}
	tests := []struct {
		name string
		pa   PreAuthorization
		in   Input
		want Verdict
	}{
		{"rule + principal glob", PreAuthorization{ID: "p", Enabled: true, RuleIDs: []string{"appr"}, Principals: []string{"workflow:nightly-*"}},
			Input{Text: "reboot", Principal: wf, At: outWin}, Allow},
		{"principal mismatch", PreAuthorization{ID: "p", Enabled: true, RuleIDs: []string{"appr"}, Principals: []string{"workflow:other"}},
			Input{Text: "reboot", Principal: wf, At: outWin}, NeedsApproval},
		{"principal by name", PreAuthorization{ID: "p", Enabled: true, RuleIDs: []string{"appr"}, Principals: []string{"anon*"}},
			Input{Text: "reboot", Principal: wf, At: outWin}, Allow},
		{"rule mismatch", PreAuthorization{ID: "p", Enabled: true, RuleIDs: []string{"other"}},
			Input{Text: "reboot", Principal: wf, At: outWin}, NeedsApproval},
		{"source mismatch", PreAuthorization{ID: "p", Enabled: true, RuleIDs: []string{"appr"}, Sources: []contracts.Source{contracts.SourceMCP}},
			Input{Text: "reboot", Principal: wf, At: outWin}, NeedsApproval},
		{"source match", PreAuthorization{ID: "p", Enabled: true, RuleIDs: []string{"appr"}, Sources: []contracts.Source{contracts.SourceWorkflow}},
			Input{Text: "reboot", Principal: wf, At: outWin}, Allow},
		{"window open", PreAuthorization{ID: "p", Enabled: true, RuleIDs: []string{"appr"}, Window: "mw"},
			Input{Text: "reboot", Principal: wf, At: inWin}, Allow},
		{"window closed reverts", PreAuthorization{ID: "p", Enabled: true, RuleIDs: []string{"appr"}, Window: "mw"},
			Input{Text: "reboot", Principal: wf, At: outWin}, NeedsApproval},
		{"expired", PreAuthorization{ID: "p", Enabled: true, RuleIDs: []string{"appr"}, NotAfter: inWin},
			Input{Text: "reboot", Principal: wf, At: outWin}, NeedsApproval},
		{"not yet expired", PreAuthorization{ID: "p", Enabled: true, RuleIDs: []string{"appr"}, NotAfter: outWin},
			Input{Text: "reboot", Principal: wf, At: inWin}, Allow},
		{"scope mismatch", PreAuthorization{ID: "p", Enabled: true, RuleIDs: []string{"appr"}, Scope: "device:x"},
			Input{Text: "reboot", Principal: wf, At: outWin, Target: Target{Device: "y"}}, NeedsApproval},
		{"scope match", PreAuthorization{ID: "p", Enabled: true, RuleIDs: []string{"appr"}, Scope: "device:x"},
			Input{Text: "reboot", Principal: wf, At: outWin, Target: Target{Device: "x"}}, Allow},
		{"block not overridden by default", PreAuthorization{ID: "p", Enabled: true, RuleIDs: []string{"blk"}},
			Input{Text: "erase", Principal: wf, At: outWin}, Block},
		{"block overridden with OverrideBlock", PreAuthorization{ID: "p", Enabled: true, RuleIDs: []string{"blk"}, OverrideBlock: true},
			Input{Text: "erase", Principal: wf, At: outWin}, Allow},
		{"action glob", PreAuthorization{ID: "p", Enabled: true, Actions: []string{"network.nat.*"}},
			Input{Kind: MatchAction, Text: "network.nat.enable", Principal: wf, At: outWin}, Allow},
		{"action glob mismatch", PreAuthorization{ID: "p", Enabled: true, Actions: []string{"config.*"}},
			Input{Kind: MatchAction, Text: "network.nat.enable", Principal: wf, At: outWin}, NeedsApproval},
		{"action globs never cover lines", PreAuthorization{ID: "p", Enabled: true, Actions: []string{"*"}},
			Input{Text: "reboot", Principal: wf, At: outWin}, NeedsApproval},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, err := NewEngine(Policy{Rules: rules, Windows: []Window{win}, PreAuth: []PreAuthorization{tt.pa}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			d := e.Evaluate(tt.in)
			if d.Verdict != tt.want {
				t.Fatalf("got %v (%s)", d.Verdict, d.Reason)
			}
			if tt.want == Allow && d.PreAuthID != "p" {
				t.Fatalf("PreAuthID %q", d.PreAuthID)
			}
		})
	}
}

func TestDecisionErr(t *testing.T) {
	if (Decision{Verdict: Allow}).Err() != nil {
		t.Fatal("allow err")
	}
	var ce *contracts.Error
	err := Decision{Verdict: Block, RuleID: "r", Reason: "no"}.Err()
	if !errors.As(err, &ce) || ce.Code != contracts.ErrRiskBlocked || ce.Details["rule_id"] != "r" || ce.Message != "no" {
		t.Fatalf("%#v", err)
	}
	err = Decision{Verdict: Block, ApprovalID: "a1"}.Err()
	if !errors.As(err, &ce) || ce.Details["pending_approval_id"] != "a1" {
		t.Fatalf("%#v", err)
	}
	err = Decision{Verdict: NeedsApproval, ApprovalID: "a2", RuleID: "r"}.Err()
	if !errors.As(err, &ce) || ce.Code != contracts.ErrApprovalRequired || ce.Details["approval_id"] != "a2" {
		t.Fatalf("%#v", err)
	}
}

func TestWindowOpen(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	e, err := NewEngine(Policy{Windows: []Window{{ID: "w", OneOff: []Span{{Start: clk.Now(), End: clk.Now().Add(time.Hour)}}}}}, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	if !e.WindowOpen("w") || e.WindowOpen("nope") {
		t.Fatal("WindowOpen")
	}
	clk.Advance(time.Hour)
	if e.WindowOpen("w") {
		t.Fatal("closed")
	}
}

func TestGlobAny(t *testing.T) {
	if globAny([]string{"a*"}, "", "") || !globAny([]string{"x", "a*"}, "", "abc") || globAny(nil, "a") {
		t.Fatal("globAny")
	}
}
