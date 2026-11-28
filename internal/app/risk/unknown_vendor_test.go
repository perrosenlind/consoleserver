package risk

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Rules modelled on the vendor defaults (registry ids/scopes).
const fortiFactory = `(?m)^\s*exec(ute)?\s+factoryreset(2)?\b`

func vendorRules(factoryAction contracts.RiskAction) []Rule {
	f := rr("vendor.fortinet.factory-reset", fortiFactory, "vendor:fortinet", factoryAction)
	f.Name = "Factory reset"
	f.Consequence = "Wipes the configuration and resets the device to factory defaults"
	f.Critical = true
	return []Rule{
		f,
		rr("vendor.fortinet.show-allow", `(?m)^\s*show\s+full-configuration`, "vendor:fortinet", contracts.RiskAllow),
		rr("vendor.cisco.write-erase", `(?m)^\s*write\s+erase`, "vendor:cisco", contracts.RiskConfirm),
		rr("vendor.cisco.reload", `(?m)^\s*reload\b`, "vendor:cisco", contracts.RiskApproval),
		rr("global.show-block", `(?m)^\s*show\s+full-configuration`, "global", contracts.RiskBlock),
	}
}

func eval(t *testing.T, e *Engine, text string, tgt Target, src contracts.Source) Decision {
	t.Helper()
	return e.Evaluate(Input{Kind: MatchLine, Text: text, Principal: contracts.Principal{Source: src}, Target: tgt})
}

func TestUnknownVendorUnion(t *testing.T) {
	e, err := NewEngine(Policy{Rules: vendorRules(contracts.RiskBlock)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	unknown := Target{}
	tests := []struct {
		name    string
		text    string
		tgt     Target
		want    Verdict
		rule    string
		unknown bool
	}{
		{"unknown vendor gets fortinet block", "execute factoryreset full", unknown, Block, "vendor.fortinet.factory-reset", true},
		{"unknown vendor gets cisco confirm", "write erase", unknown, NeedsConfirm, "vendor.cisco.write-erase", true},
		{"unknown vendor gets cisco approval", "reload", unknown, NeedsApproval, "vendor.cisco.reload", true},
		// The fortinet allow rule must not leak to unknown sessions: the
		// global block decides.
		{"vendor allow does not apply to unknown", "show full-configuration", unknown, Block, "global.show-block", false},
		{"known fortinet: vendor allow beats global block", "show full-configuration", Target{Vendor: "fortinet"}, Allow, "vendor.fortinet.show-allow", false},
		{"known cisco does not get fortinet rules", "execute factoryreset full", Target{Vendor: "cisco"}, Allow, "", false},
		{"known fortinet does not get cisco rules", "write erase", Target{Vendor: "fortinet"}, Allow, "", false},
		{"known fortinet gets its block", "execute factoryreset", Target{Vendor: "fortinet"}, Block, "vendor.fortinet.factory-reset", false},
		{"profile-only target is vendor unknown", "write erase", Target{Profile: "p1"}, NeedsConfirm, "vendor.cisco.write-erase", true},
		{"benign line", "show system status", unknown, Allow, "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := eval(t, e, tc.text, tc.tgt, contracts.SourceWeb)
			if d.Verdict != tc.want || d.RuleID != tc.rule || d.VendorUnknown != tc.unknown {
				t.Fatalf("got %+v", d)
			}
		})
	}
	// Device-scoped allow still overrides the union (precedence unchanged).
	e2, _ := NewEngine(Policy{Rules: append(vendorRules(contracts.RiskBlock),
		rr("dev.allow", `factoryreset`, "device:d1", contracts.RiskAllow))}, nil)
	if d := eval(t, e2, "execute factoryreset", Target{Device: "d1"}, contracts.SourceWeb); d.Verdict != Allow || d.RuleID != "dev.allow" {
		t.Fatalf("device allow: %+v", d)
	}
}

func TestUnknownVendorWindowGatedAllowDoesNotApply(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 28, 23, 0, 0, 0, time.UTC)) // a Saturday
	w := Window{ID: "w", TZ: "UTC", Weekly: []WeeklySpan{{Days: []time.Weekday{time.Saturday}, Start: "22:00", End: "23:59"}}}
	gated := rr("vendor.cisco.preauth", `(?m)^\s*reload\b`, "vendor:cisco", contracts.RiskAllow)
	gated.MaintenanceWindow = "w"
	e, err := NewEngine(Policy{Rules: append(vendorRules(contracts.RiskBlock), gated), Windows: []Window{w}}, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	if d := eval(t, e, "reload", Target{Vendor: "cisco"}, contracts.SourceWeb); d.Verdict != Allow || d.PreAuthID != "vendor.cisco.preauth" {
		t.Fatalf("known cisco in window: %+v", d)
	}
	if d := eval(t, e, "reload", Target{}, contracts.SourceWeb); d.Verdict != NeedsApproval {
		t.Fatalf("unknown vendor must not get the vendor pre-authorization: %+v", d)
	}
}

func TestVerdictHelpers(t *testing.T) {
	order := []Verdict{Allow, NeedsApproval, NeedsConfirm, Block}
	for i := 1; i < len(order); i++ {
		if order[i].Rank() <= order[i-1].Rank() {
			t.Fatalf("rank order %v", order)
		}
	}
	for v, want := range map[Verdict]contracts.RiskAction{Allow: contracts.RiskAllow, NeedsApproval: contracts.RiskApproval,
		NeedsConfirm: contracts.RiskConfirm, Block: contracts.RiskBlock} {
		if v.Action() != want {
			t.Fatalf("%v action %s", v, v.Action())
		}
		if vv, ok := verdictOf(want); !ok || vv != v {
			t.Fatalf("verdictOf(%s)", want)
		}
	}
	if NeedsConfirm.String() != "confirm" || !NeedsConfirm.Held() || !NeedsApproval.Held() || Block.Held() || Allow.Held() {
		t.Fatal("confirm helpers")
	}
	if Verdict(9).Rank() != 0 || Verdict(9).Action() != contracts.RiskAllow {
		t.Fatal("unknown verdict")
	}
	if _, err := NewEngine(Policy{Default: NeedsConfirm}, nil); err != nil {
		t.Fatal("confirm default", err)
	}
	if _, err := NewEngine(Policy{Default: Verdict(4)}, nil); err == nil {
		t.Fatal("bad default accepted")
	}
	// Within one scope confirm beats approval, block beats confirm.
	e, _ := NewEngine(Policy{Rules: []Rule{
		rr("a", `x`, "", contracts.RiskApproval), rr("c", `x`, "", contracts.RiskConfirm), rr("b", `xy`, "", contracts.RiskBlock),
	}}, nil)
	if d := eval(t, e, "x", Target{}, contracts.SourceWeb); d.Verdict != NeedsConfirm || d.RuleID != "c" || !strings.Contains(d.Reason, "confirmation") {
		t.Fatalf("%+v", d)
	}
	if d := eval(t, e, "xy", Target{}, contracts.SourceWeb); d.Verdict != Block {
		t.Fatalf("%+v", d)
	}
}

func TestDecisionErrDetails(t *testing.T) {
	d := Decision{Verdict: NeedsConfirm, RuleID: "r", RuleName: "Factory reset", Scope: "vendor:fortinet", ApprovalID: "apr1",
		Consequence: "wipes", Critical: true, VendorUnknown: true, Mode: ModeConfirm, ConfirmPhrase: "FGT-LAB-A",
		Command: "execute factoryreset", Vendor: "fortinet", DeviceID: "d1", DeviceName: "FGT-LAB-A"}
	var ce *contracts.Error
	if !errors.As(d.Err(), &ce) || ce.Code != contracts.ErrApprovalRequired {
		t.Fatal(d.Err())
	}
	for k, want := range map[string]any{"approval_id": "apr1", "mode": ModeConfirm, "confirm_phrase": "FGT-LAB-A", "rule_name": "Factory reset",
		"consequence": "wipes", "critical": true, "vendor_unknown": true, "command": "execute factoryreset", "device_name": "FGT-LAB-A",
		"device_id": "d1", "vendor": "fortinet", "scope": "vendor:fortinet", "rule_id": "r"} {
		if ce.Details[k] != want {
			t.Fatalf("details[%s] = %v", k, ce.Details[k])
		}
	}
	// Approval without mode defaults to approval; no phrase key.
	d = Decision{Verdict: NeedsApproval, RuleID: "r", ApprovalID: "a"}
	errors.As(d.Err(), &ce)
	if ce.Details["mode"] != ModeApproval || ce.Details["confirm_phrase"] != nil || ce.Details["rule_name"] != nil {
		t.Fatalf("%+v", ce.Details)
	}
	d = Decision{Verdict: Block, RuleID: "r", ApprovalID: "p"}
	errors.As(d.Err(), &ce)
	if ce.Code != contracts.ErrRiskBlocked || ce.Details["pending_approval_id"] != "p" {
		t.Fatalf("%+v", ce)
	}
	if (Decision{Verdict: Allow}).Err() != nil {
		t.Fatal("allow err")
	}
}

func TestConfirmPhrase(t *testing.T) {
	if ConfirmPhrase(Target{}) != "RUN" || ConfirmPhrase(Target{DeviceName: "  "}) != "RUN" || ConfirmPhrase(Target{DeviceName: " CONSOLE-02 "}) != "CONSOLE-02" {
		t.Fatal("phrase")
	}
}

// unknownFixture is a filter over the vendor rules for a serial session
// whose vendor is unknown (no linked device, no identification).
func unknownFixture(t *testing.T, factoryAction contracts.RiskAction, tgt Target) *fixture {
	t.Helper()
	return newFixture(t, vendorRules(factoryAction), func(c *FilterConfig) {
		c.Resolve = func(context.Context, contracts.Session) (Target, error) { return tgt, nil }
		c.ConfirmMode = func() string { return ConfirmPhraseDevice }
	})
}

// The global critical-confirmation mode picks the phrase carried in the
// refusal details and the approval context (default RUN).
func TestCriticalConfirmationModes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mode  func() string
		phase string
		mode2 string
	}{
		{"nil = RUN", nil, "RUN", ConfirmPhraseRun},
		{"bogus = RUN", func() string { return "bogus" }, "RUN", ConfirmPhraseRun},
		{"run", func() string { return ConfirmPhraseRun }, "RUN", ConfirmPhraseRun},
		{"device", func() string { return ConfirmPhraseDevice }, "CONSOLE-02", ConfirmPhraseDevice},
		{"click", func() string { return ConfirmClick }, "", ConfirmClick},
	} {
		fx := newFixture(t, vendorRules(contracts.RiskConfirm), func(c *FilterConfig) {
			c.Resolve = func(context.Context, contracts.Session) (Target, error) {
				return Target{Device: "d1", DeviceName: "CONSOLE-02"}, nil
			}
			c.ConfirmMode = tc.mode
		})
		d, err := fx.typeKeysS(t, webC1, "execute factoryreset full\r")
		var ce *contracts.Error
		if !errors.As(err, &ce) || d.ConfirmPhrase != tc.phase || d.ConfirmMode != tc.mode2 || ce.Details["confirm_mode"] != tc.mode2 {
			t.Fatalf("%s: %+v %v", tc.name, d, err)
		}
		_, has := ce.Details["confirm_phrase"]
		a, _ := fx.store.Get(context.Background(), approvalID(t, err))
		if has != (tc.phase != "") || a.Context["critical"] != true || a.Context["confirm_phrase"] != tc.phase || a.Context["confirm_mode"] != tc.mode2 {
			t.Fatalf("%s: details %+v ctx %+v", tc.name, ce.Details, a.Context)
		}
	}
}

func TestPhraseHelpers(t *testing.T) {
	if !ValidConfirmMode("click") || ValidConfirmMode("") || NormalizeConfirmMode("x") != ConfirmPhraseRun {
		t.Fatal("modes")
	}
	tg := Target{DeviceName: "FGT-A"}
	if PhraseFor(ConfirmClick, tg) != "" || PhraseFor("", tg) != "RUN" || PhraseFor(ConfirmPhraseDevice, tg) != "FGT-A" {
		t.Fatal("PhraseFor")
	}
	if !PhraseMatches(" fgt-a ", "x", "FGT-A") || PhraseMatches("", "") || PhraseMatches("a", "b") || !PhraseMatches("ＲＵＮ", "RUN") {
		t.Fatal("PhraseMatches")
	}
}

var serialSess = contracts.Session{ID: "s1", Kind: contracts.KindSerial, Target: "adp1", Title: "CONSOLE-02"}

func (fx *fixture) sendS(t *testing.T, p contracts.Principal, data string) (Decision, error) {
	t.Helper()
	return fx.f.Check(context.Background(), serialSess, contracts.TXRequest{Data: []byte(data), Principal: p})
}

func (fx *fixture) typeKeysS(t *testing.T, p contracts.Principal, s string) (Decision, error) {
	t.Helper()
	for i := 0; i < len(s)-1; i++ {
		if d, err := fx.sendS(t, p, s[i:i+1]); err != nil || d.Verdict != Allow {
			t.Fatalf("key %q: %v %v", s[i], d, err)
		}
	}
	return fx.sendS(t, p, s[len(s)-1:])
}

func nextEvent(t *testing.T, fx *fixture, typ string) contracts.Event {
	t.Helper()
	for {
		select {
		case ev := <-fx.sink.C:
			if ev.Type == typ {
				return ev
			}
		default:
			t.Fatalf("no %s event", typ)
		}
	}
}

func noEvent(t *testing.T, fx *fixture) {
	t.Helper()
	select {
	case ev := <-fx.sink.C:
		t.Fatalf("unexpected event %+v", ev)
	default:
	}
}

// The reproduced bug: a WEB user types "execute factoryreset full" into a
// serial console whose vendor is unknown; the fortinet block rule must
// apply, nothing past the terminator may be sent, an event must be
// emitted, and the repeated Enter must stay blocked until ^U.
func TestWebUnknownVendorFactoryResetBlocked(t *testing.T) {
	fx := unknownFixture(t, contracts.RiskBlock, Target{})
	d, err := fx.typeKeysS(t, webC1, "execute factoryreset full\r")
	var ce *contracts.Error
	if d.Verdict != Block || d.RuleID != "vendor.fortinet.factory-reset" || !errors.As(err, &ce) || ce.Code != contracts.ErrRiskBlocked {
		t.Fatalf("%+v %v", d, err)
	}
	if ce.Details["rule_name"] != "Factory reset" || ce.Details["command"] != "execute factoryreset full" || ce.Details["vendor_unknown"] != true {
		t.Fatalf("details %+v", ce.Details)
	}
	ev := nextEvent(t, fx, "risk.blocked")
	if ev.Category != "risk" || ev.SessionID != "s1" || ev.AdapterID != "adp1" || ev.Source != contracts.SourceWeb ||
		ev.Data["rule_id"] != "vendor.fortinet.factory-reset" || ev.Data["command"] != "execute factoryreset full" || ev.Data["client_id"] != "c1" {
		t.Fatalf("event %+v", ev)
	}
	if !d.Audited {
		t.Fatal("decision not marked audited")
	}
	// The second Enter re-completes the same line: blocked again, and the
	// event repeats (the UI shows the notice each time).
	if d, err := fx.sendS(t, webC1, "\r"); d.Verdict != Block || errCode(err) != contracts.ErrRiskBlocked {
		t.Fatalf("second enter: %+v %v", d, err)
	}
	nextEvent(t, fx, "risk.blocked")
	// ^U ("Clear line") clears the assembler; the next unrelated line passes.
	if d, err := fx.sendS(t, webC1, "\x15"); err != nil || d.Verdict != Allow {
		t.Fatalf("^U: %+v %v", d, err)
	}
	fx.f.ObserveRX("s1", []byte("\r\x1b[KFGT # ")) // the device echoes the erase
	if d, err := fx.typeKeysS(t, webC1, "get system status\r"); err != nil || d.Verdict != Allow {
		t.Fatalf("after ^U: %+v %v", d, err)
	}
	// Paste: the whole line in one request is refused as a unit.
	if d, err := fx.sendS(t, webC1, "execute factoryreset full\r"); d.Verdict != Block || err == nil {
		t.Fatalf("paste: %+v %v", d, err)
	}
	// ^C also abandons the line.
	if d, _ := fx.sendS(t, webC1, "\x03"); d.Verdict != Allow {
		t.Fatal("^C")
	}
	if d, err := fx.sendS(t, webC1, "\r"); err != nil || d.Verdict != Allow {
		t.Fatalf("enter after ^C: %+v %v", d, err)
	}
}

func TestKnownCiscoSessionDoesNotGetFortinetRules(t *testing.T) {
	fx := unknownFixture(t, contracts.RiskBlock, Target{Vendor: "cisco", Device: "d1"})
	if d, err := fx.typeKeysS(t, webC1, "execute factoryreset full\r"); err != nil || d.Verdict != Allow {
		t.Fatalf("%+v %v", d, err)
	}
	noEvent(t, fx)
}

// Interactive confirm: the line is held, the typing user confirms it
// ("Run anyway" = approve), the line is resubmitted exactly once and the
// identical resend passes.
func TestWebConfirmRunAnyway(t *testing.T) {
	fx := unknownFixture(t, contracts.RiskConfirm, Target{Device: "d1", DeviceName: "CONSOLE-02"})
	d, err := fx.typeKeysS(t, webC1, "execute factoryreset full\r")
	if d.Verdict != NeedsConfirm || d.Mode != ModeConfirm || d.ConfirmPhrase != "CONSOLE-02" {
		t.Fatalf("%+v", d)
	}
	id := approvalID(t, err)
	var ce *contracts.Error
	errors.As(err, &ce)
	if ce.Details["mode"] != ModeConfirm || ce.Details["confirm_phrase"] != "CONSOLE-02" || ce.Details["consequence"] == nil || ce.Details["device_name"] != "CONSOLE-02" {
		t.Fatalf("details %+v", ce.Details)
	}
	a, _ := fx.store.Get(context.Background(), id)
	if a.Context["mode"] != ModeConfirm || a.Context["self_decidable"] != true || a.Context["critical"] != true ||
		a.Context["confirm_phrase"] != "CONSOLE-02" || a.Context["adapter_id"] != "adp1" || a.Command != "execute factoryreset full" || a.DeviceID != "d1" {
		t.Fatalf("approval %+v", a)
	}
	ev := nextEvent(t, fx, "risk.approval_requested")
	if ev.Data["approval_id"] != id || ev.Data["mode"] != ModeConfirm || ev.DeviceID != "d1" || ev.AdapterID != "adp1" {
		t.Fatalf("event %+v", ev)
	}
	// While held, other keystrokes are refused with the pending id.
	if _, err := fx.sendS(t, webC1, "x"); errCode(err) != contracts.ErrRiskBlocked {
		t.Fatal("held session accepted input", err)
	}
	if _, err := fx.store.Approve(context.Background(), id, "anonymous@WEB"); err != nil {
		t.Fatal(err)
	}
	rs := fx.rs.get()
	if len(rs) != 1 || string(rs[0].Data) != "\r" || rs[0].Principal != webC1 {
		t.Fatalf("resubmits %+v", rs)
	}
	if d, err := fx.sendS(t, webC1, "\r"); err != nil || d.Verdict != Allow || d.ApprovalID != id {
		t.Fatalf("resend: %+v %v", d, err)
	}
	// Exactly once: the next identical Enter needs a new confirmation.
	if d, _ := fx.typeKeysS(t, webC1, "execute factoryreset\r"); d.Verdict != NeedsConfirm {
		t.Fatalf("grant reused: %+v", d)
	}
	if n := len(fx.rs.get()); n != 1 {
		t.Fatalf("resubmitted %d times", n)
	}
}

// Cancel = ^U from the typing client: the approval is withdrawn, nothing
// is sent, the line is cleared and the next Enter works.
func TestWebConfirmCancel(t *testing.T) {
	fx := unknownFixture(t, contracts.RiskConfirm, Target{})
	d, err := fx.typeKeysS(t, webC1, "execute factoryreset full\r")
	id := approvalID(t, err)
	if d.ConfirmPhrase != "RUN" {
		t.Fatalf("phrase %q", d.ConfirmPhrase)
	}
	if d, err := fx.sendS(t, webC1, "\x15"); err != nil || d.Verdict != Allow {
		t.Fatalf("cancel: %+v %v", d, err)
	}
	a, _ := fx.store.Get(context.Background(), id)
	if a.State != contracts.ApprovalDenied || a.DecidedBy != "withdrawn:c1" {
		t.Fatalf("approval %+v", a)
	}
	fx.f.ObserveRX("s1", []byte("\r\x1b[KFGT # ")) // the device echoes the erase
	if d, err := fx.sendS(t, webC1, "\r"); err != nil || d.Verdict != Allow {
		t.Fatalf("enter after cancel: %+v %v", d, err)
	}
	if len(fx.rs.get()) != 0 {
		t.Fatal("cancelled line resubmitted")
	}
}

// Automation sources never confirm themselves: a confirm rule becomes an
// approval for a human.
func TestAutomationConfirmRuleNeedsApproval(t *testing.T) {
	fx := unknownFixture(t, contracts.RiskConfirm, Target{Vendor: "fortinet"})
	for _, p := range []contracts.Principal{mcpA,
		{Source: contracts.SourceREST, ClientID: "r"}, {Source: contracts.SourceMacro, ClientID: "m"}, {Source: contracts.SourceWorkflow, ClientID: "w"}} {
		d, err := fx.sendS(t, p, "execute factoryreset\r")
		if d.Verdict != NeedsApproval || d.Mode != ModeApproval {
			t.Fatalf("%s: %+v", p.Source, d)
		}
		id := approvalID(t, err)
		a, _ := fx.store.Get(context.Background(), id)
		if a.Context["mode"] != ModeApproval || a.Context["self_decidable"] != false || a.Context["interactive"] != false {
			t.Fatalf("%s: %+v", p.Source, a.Context)
		}
	}
}

func TestActionGuardConfirmIsApproval(t *testing.T) {
	e, _ := NewEngine(Policy{Rules: []Rule{{RiskRule: contracts.RiskRule{ID: "a", Pattern: `^config\.apply$`, Action: contracts.RiskConfirm, Enabled: true}, Kind: MatchAction}}}, nil)
	st := NewMemStore(MemConfig{})
	g := NewActionGuard(e, st, 0, 0, nil)
	defer g.Close()
	d, err := g.Check(context.Background(), ActionRequest{Action: "config.apply", Principal: webC1})
	if d.Verdict != NeedsApproval || errCode(err) != contracts.ErrApprovalRequired {
		t.Fatalf("%+v %v", d, err)
	}
}
