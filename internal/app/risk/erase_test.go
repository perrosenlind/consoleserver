package risk

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestEraseBytes(t *testing.T) {
	tests := []struct {
		mode string
		n    int
		want string
	}{
		{EraseDel, 3, "\x7f\x7f\x7f"},
		{EraseBS, 2, "\b\b"},
		{EraseCtrlU, 5, "\x15"},
		{EraseDelCtrlU, 2, "\x7f\x7f\x15"},
		{EraseBSCtrlU, 1, "\b\x15"},
		{"", 2, "\x7f\x7f\x15"},       // default
		{"bogus", 1, "\x7f\x15"},      // invalid -> default
		{EraseDel, -4, ""},            // negative clamps to 0
		{EraseDel, 9, "\x7f\x7f\x7f"}, // clamped to max
		{EraseDelCtrlU, 0, "\x15"},
	}
	for _, tc := range tests {
		if got := string(EraseBytes(tc.mode, tc.n, 3)); got != tc.want {
			t.Errorf("EraseBytes(%q,%d) = %q want %q", tc.mode, tc.n, got, tc.want)
		}
	}
	if len(EraseBytes(EraseDel, 100, 0)) != 100 {
		t.Fatal("max 0 = unbounded")
	}
	for _, m := range []string{EraseDel, EraseBS, EraseCtrlU, EraseDelCtrlU, EraseBSCtrlU} {
		if !ValidLineErase(m) || NormLineErase(m) != m {
			t.Fatal(m)
		}
	}
	if ValidLineErase("") || NormLineErase("x") != DefaultLineErase {
		t.Fatal("invalid")
	}
}

func TestIsErase(t *testing.T) {
	for in, want := range map[string]bool{
		"": false, "\x7f": true, "\b\b": true, "\x15": true, "\x03": true, "\x17": true,
		"\x7f\x7f\x15": true, "a": false, "\x7fa": false, "\r": false,
	} {
		if isErase([]byte(in)) != want {
			t.Errorf("isErase(%q) != %v", in, want)
		}
		if want && !isCancel([]byte(in)) {
			t.Errorf("isCancel(%q)", in)
		}
	}
}

// echo feeds the device's echo of s (as a device that echoes typing).
func (fx *fixture) echo(s string) { fx.f.ObserveRX("s1", []byte(s)) }

// The reported field case: FortiGate login prompt, which ignores ^U.
// Cancel withdraws, but the device still shows (and holds) the line, so
// the next Enter is checked again instead of being sent unchecked.
func TestCancelDeviceIgnoresCtrlU(t *testing.T) {
	fx := unknownFixture(t, contracts.RiskConfirm, Target{})
	fx.echo("FGT-LAB-A login: ")
	for _, c := range "execute factoryreset" {
		if d, err := fx.sendS(t, webC1, string(c)); err != nil || d.Verdict != Allow {
			t.Fatal(d, err)
		}
		fx.echo(string(c))
	}
	d, err := fx.sendS(t, webC1, "\r")
	id := approvalID(t, err)
	if d.Verdict != NeedsConfirm || d.LineLength != 20 || d.LineErase != DefaultLineErase {
		t.Fatalf("%+v", d)
	}
	// Cancel = ^U only (an old client); the device ignores it, echoes nothing.
	if d, err := fx.sendS(t, webC1, "\x15"); err != nil || d.Verdict != Allow {
		t.Fatalf("cancel %+v %v", d, err)
	}
	if a, _ := fx.store.Get(context.Background(), id); a.State != contracts.ApprovalDenied {
		t.Fatalf("not withdrawn: %+v", a)
	}
	d, err = fx.sendS(t, webC1, "\r")
	if d.Verdict != NeedsConfirm || d.Command != "execute factoryreset" {
		t.Fatalf("Enter after ignored ^U must re-prompt: %+v %v", d, err)
	}
	// Even after unrelated RX that still shows the line, it stays checked.
	if _, err := fx.sendS(t, webC1, "\x15"); err != nil {
		t.Fatal(err)
	}
	fx.echo("\a")
	if d, _ := fx.sendS(t, webC1, "\r"); d.Verdict != NeedsConfirm {
		t.Fatalf("bell: %+v", d)
	}
	// Cancel with DEL (the FortiOS erase): a DEL-only frame withdraws and the
	// device echoes the erase; the line is empty and Enter is harmless.
	if d, err := fx.sendS(t, webC1, strings.Repeat("\x7f", 20)); err != nil || d.Verdict != Allow {
		t.Fatalf("DEL cancel %+v %v", d, err)
	}
	if fx.f.PendingHold("s1") != "" {
		t.Fatal("DEL frame did not withdraw")
	}
	fx.echo(strings.Repeat("\b \b", 20))
	if d, err := fx.sendS(t, webC1, "\r"); err != nil || d.Verdict != Allow {
		t.Fatalf("after echoed erase: %+v %v", d, err)
	}
	if len(fx.rs.get()) != 0 {
		t.Fatal("resubmitted")
	}
}

// A console message ending the display line is not a confirmation: the
// device still holds the text. Only an in-place erase echo or a fresh
// prompt after a newline confirms.
func TestEraseConfirmation(t *testing.T) {
	setup := func(t *testing.T) *fixture {
		fx := unknownFixture(t, contracts.RiskConfirm, Target{})
		fx.echo("FGT-LAB-A login: ")
		for _, c := range "execute factoryreset" {
			if _, err := fx.sendS(t, webC1, string(c)); err != nil {
				t.Fatal(err)
			}
			fx.echo(string(c))
		}
		if _, err := fx.sendS(t, webC1, "\x15"); err != nil { // ignored by the device
			t.Fatal(err)
		}
		return fx
	}
	held := func(t *testing.T, fx *fixture, what string, want Verdict) {
		t.Helper()
		if d, _ := fx.sendS(t, webC1, "\r"); d.Verdict != want {
			t.Fatalf("%s: %+v", what, d)
		}
	}
	fx := setup(t)
	fx.echo("\r\nlink up\r\n")
	held(t, fx, "async message", NeedsConfirm)

	fx = setup(t)
	fx.echo("\r\nlog")
	fx.echo("more")
	held(t, fx, "chunked message", NeedsConfirm)

	fx = setup(t)
	fx.echo("^C\r\n")
	fx.echo("R1# ")
	held(t, fx, "chunked fresh prompt", Allow)

	fx = setup(t)
	fx.echo("\r\x1b[KFGT-LAB-A login: ") // in-place redraw
	held(t, fx, "redraw", Allow)

	for _, tc := range []struct {
		disp, stale string
		nl, want    bool
	}{
		{"R1#", "reload", true, true},
		{"FGT-LAB-A login:", "x", true, true},
		{"link up", "x", true, false},
		{"", "x", true, false},
		{"", "x", false, true},
		{"R1# reload", "reload", false, false},
		{"R1# reload", "reload ", true, false},
	} {
		if got := confirmErase(tc.disp, tc.stale, tc.nl); got != tc.want {
			t.Errorf("confirmErase(%q,%q,%v) = %v", tc.disp, tc.stale, tc.nl, got)
		}
	}
}

// Without any echo the old text stays: typing more after an unconfirmed
// ^U is checked as old+new (what a device that ignored ^U holds).
func TestUnconfirmedEraseConcatenates(t *testing.T) {
	fx := unknownFixture(t, contracts.RiskBlock, Target{})
	if _, err := fx.typeKeysS(t, webC1, "execute fac\x15toryreset"); err != nil {
		t.Fatal(err)
	}
	d, err := fx.sendS(t, webC1, "\r")
	if d.Verdict != Block || errCode(err) != contracts.ErrRiskBlocked || d.Command != "execute factoryreset" {
		t.Fatalf("%+v %v", d, err)
	}
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Details["line_erase"] != DefaultLineErase || ce.Details["line_length"] != 20 {
		t.Fatalf("details %+v", err)
	}
	// ^C is treated the same way (FortiOS login ignores it too).
	fx2 := unknownFixture(t, contracts.RiskBlock, Target{})
	if _, err := fx2.typeKeysS(t, webC1, "exec factoryreset\x03"); err != nil {
		t.Fatal(err)
	}
	if d, _ := fx2.sendS(t, webC1, "\r"); d.Verdict != Block {
		t.Fatalf("^C: %+v", d)
	}
	fx2.echo("^C\r\nFGT # ")
	if d, err := fx2.sendS(t, webC1, "\r"); err != nil || d.Verdict != Allow {
		t.Fatalf("^C echoed: %+v %v", d, err)
	}
	// A sent line ends the old text: the device consumed its whole line.
	fx3 := newFixture(t, defaultRules(), nil)
	if _, err := fx3.typeKeys(t, webC1, "rebootx\bshow"); err != nil {
		t.Fatal(err)
	}
	if d, _ := fx3.send(t, webC1, "\r"); d.Verdict != NeedsApproval || d.Command != "rebootshow" {
		t.Fatalf("partial edit: %+v", d)
	}
	fx3b := newFixture(t, defaultRules(), nil)
	if _, err := fx3b.typeKeys(t, webC1, "showx\b\r"); err != nil {
		t.Fatal(err)
	}
	if d, err := fx3b.send(t, webC1, "\r"); err != nil || d.Verdict != Allow {
		t.Fatalf("stale survived a sent line: %+v %v", d, err)
	}
}

// Broker restart: the assembler is empty but the device line (from RX)
// holds a risky command; the bare Enter is checked against it.
func TestDisplayOnlyLineChecked(t *testing.T) {
	fx := unknownFixture(t, contracts.RiskConfirm, Target{})
	fx.echo("\r\nFGT-LAB-A login: execute factoryreset")
	d, err := fx.sendS(t, webC1, "\r")
	id := approvalID(t, err)
	if d.Verdict != NeedsConfirm || d.Command != "execute factoryreset" || d.LineLength != 20 {
		t.Fatalf("%+v", d)
	}
	a, _ := fx.store.Get(context.Background(), id)
	if a.Command != "execute factoryreset" || a.Context["line_length"] != 20 || a.Context["line_erase"] != DefaultLineErase {
		t.Fatalf("approval %+v", a)
	}
	// CRLF: the LF of a CR already checked is not a second line.
	fx2 := unknownFixture(t, contracts.RiskBlock, Target{})
	fx2.echo("FGT # execute factoryreset")
	if d, _ := fx2.sendS(t, webC1, "\r"); d.Verdict != Block {
		t.Fatal(d)
	}
	// An empty prompt is fine.
	fx3 := unknownFixture(t, contracts.RiskBlock, Target{})
	for _, p := range []string{"FGT-LAB-A login: ", "\r\nFGT # ", "\r\nR1#", "\r\nrandom output"} {
		fx3.echo(p)
		if d, err := fx3.sendS(t, webC1, "\r"); err != nil || d.Verdict != Allow {
			t.Fatalf("%q: %+v %v", p, d, err)
		}
	}
	// Cisco prompt without a space.
	fx4 := newFixture(t, []Rule{rr("anch", `^reload\b`, "", contracts.RiskApproval)}, nil)
	fx4.echo("R1#reload")
	if d, _ := fx4.send(t, webC1, "\r"); d.Verdict != NeedsApproval || d.Command != "reload" {
		t.Fatalf("cisco: %+v", d)
	}
}

func TestLineEraseHook(t *testing.T) {
	for mode, want := range map[string]string{EraseDel: EraseDel, EraseCtrlU: EraseCtrlU, "nonsense": DefaultLineErase} {
		var got Target
		fx := newFixture(t, defaultRules(), func(c *FilterConfig) {
			c.Resolve = func(context.Context, contracts.Session) (Target, error) { return Target{Vendor: "fortinet"}, nil }
			c.LineErase = func(t Target) string { got = t; return mode }
		})
		d, err := fx.typeKeys(t, webC1, "write erase\r")
		var ce *contracts.Error
		if d.LineErase != want || !errors.As(err, &ce) || ce.Details["line_erase"] != want || got.Vendor != "fortinet" {
			t.Fatalf("%s: %+v %v", mode, d, err)
		}
	}
	// The display model is bounded by MaxLine: so is the length.
	fx := newFixture(t, defaultRules(), func(c *FilterConfig) { c.MaxLine = 8 })
	fx.echo("# erase " + strings.Repeat("x", 20))
	if d, _ := fx.send(t, webC1, "\r"); d.Verdict != Block || d.LineLength != 5 {
		t.Fatalf("%+v", d)
	}
}

func TestDecisionDetailsLineErase(t *testing.T) {
	d := Decision{Verdict: Block, LineErase: EraseDel, LineLength: 3}
	var ce *contracts.Error
	if !errors.As(d.Err(), &ce) || ce.Details["line_erase"] != EraseDel || ce.Details["line_length"] != 3 {
		t.Fatal(ce)
	}
	d = Decision{Verdict: Block}
	errors.As(d.Err(), &ce)
	if _, ok := ce.Details["line_length"]; ok {
		t.Fatal("zero length reported")
	}
	if !bytes.Equal(EraseBytes(d.LineErase, 1, 0), []byte{cDEL, cU}) {
		t.Fatal("default bytes")
	}
}
