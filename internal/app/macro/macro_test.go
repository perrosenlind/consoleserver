package macro

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/expr"
	"github.com/perrosenlind/consoleserver/internal/app/macro/macrotest"
	"github.com/perrosenlind/consoleserver/internal/app/workflow/clock"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func bp(b bool) *bool { return &b }

func ms(d time.Duration) contracts.Duration { return contracts.Duration(d) }

func TestRebootWaitsForLogin(t *testing.T) {
	b := macrotest.New()
	b.On("s1", macrotest.Rule{Match: "reboot", Reply: []string{"The system is going down NOW!\r\n"}})
	b.OnSend = func(sid, data string) error {
		if strings.Contains(data, "reboot") {
			time.AfterFunc(20*time.Millisecond, func() {
				// ANSI sequences split across chunks, as a real console would.
				b.Emit(sid, "\x1b[2", "J\x1b[1;1HFGT-LAB-A lo", "gin: ")
			})
		}
		return nil
	}
	m := &Macro{ID: "reboot", Name: "Reboot", Steps: []Step{
		{Op: OpSend, Text: "reboot"},
		{Op: OpWaitFor, Pattern: `(\S+) login:`, Regex: true, Timeout: ms(2 * time.Second), Var: "host"},
	}}
	r := &Runner{Broker: b}
	res, err := r.Run(context.Background(), "s1", m, Options{})
	if err != nil {
		t.Fatalf("run: %v (%+v)", err, res)
	}
	if res.Status != StatusSucceeded || res.Vars["host"] != "FGT-LAB-A" || res.FailedStep != -1 {
		t.Fatalf("res=%+v", res)
	}
	if got := b.SentData("s1"); len(got) != 1 || got[0] != "reboot\r" {
		t.Fatalf("sent %q", got)
	}
	sent := b.Sent()[0]
	if sent.Principal.Source != contracts.SourceMacro || !strings.HasPrefix(sent.Principal.ClientID, "macro-") {
		t.Fatalf("principal %+v", sent.Principal)
	}
	at := b.Attaches()
	if len(at) != 1 || at[0].Source != contracts.SourceMacro {
		t.Fatalf("attach %+v", at)
	}
	if !strings.Contains(res.Output(), "going down") || strings.Contains(res.Output(), "\x1b") {
		t.Fatalf("output %q", res.Output())
	}
	if b.Subscribers("s1") != 0 {
		t.Fatal("subscription not closed")
	}
	if res.FinishedAt.Before(res.StartedAt) {
		t.Fatal("times")
	}
}

func TestExpectAnyPagerAndBranches(t *testing.T) {
	b := macrotest.New()
	b.On("s", macrotest.Rule{Match: "show run", Reply: []string{"line1\n--More--"}})
	b.On("s", macrotest.Rule{Match: " ", Reply: []string{"\rline2\nFGT # "}})
	m := &Macro{Newline: "\n", Steps: []Step{
		{Op: OpSend, Text: "show run"},
		{Op: OpExpectAny, Timeout: ms(time.Second), Cases: []Case{
			{Pattern: "--More--", Action: ActionSend, Send: " "},
			{Pattern: `(\S+) # $`, Regex: true, Var: "prompt"},
			{Pattern: "Permission denied", Action: ActionFail, Message: "denied"},
		}},
		{Op: OpSetVar, Var: "pp", Value: "${vars.prompt}!"},
	}}
	res, err := (&Runner{Broker: b}).Run(context.Background(), "s", m, Options{Source: contracts.SourceWorkflow})
	if err != nil {
		t.Fatal(err, res)
	}
	if res.Vars["prompt"] != "FGT" || res.Vars["pp"] != "FGT!" {
		t.Fatalf("%+v", res.Vars)
	}
	if got := b.SentData("s"); len(got) != 2 || got[0] != "show run\n" || got[1] != " " {
		t.Fatalf("%q", got)
	}
	if b.Sent()[0].Principal.Source != contracts.SourceWorkflow {
		t.Fatal("source")
	}
}

func TestCaseFailAndGoto(t *testing.T) {
	b := macrotest.New()
	b.On("s", macrotest.Rule{Match: "login", Reply: []string{"Permission denied\n"}})
	m := &Macro{Steps: []Step{
		{Op: OpSend, Text: "login"},
		{Op: OpExpectAny, Cases: []Case{
			{Pattern: "Permission denied", Action: ActionFail, Message: "bad creds for ${inputs.user}"},
		}},
	}}
	res, err := (&Runner{Broker: b}).Run(context.Background(), "s", m, Options{Inputs: map[string]any{"user": "admin"}})
	if !errors.Is(err, ErrFailed) || !strings.Contains(err.Error(), "bad creds for admin") || res.FailedStep != 1 || res.Status != StatusFailed {
		t.Fatalf("err=%v res=%+v", err, res)
	}
	// default fail message
	m.Steps[1].Cases[0].Message = ""
	_, err = (&Runner{Broker: b}).Run(context.Background(), "s", m, Options{})
	if !errors.Is(err, ErrFailed) || !strings.Contains(err.Error(), "matched Permission denied") {
		t.Fatal(err)
	}

	b2 := macrotest.New()
	b2.On("s", macrotest.Rule{Match: "x", Reply: []string{"ERR"}})
	m2 := &Macro{Steps: []Step{
		{Op: OpSend, Text: "x"},
		{Op: OpExpectAny, Cases: []Case{{Pattern: "ERR", Action: ActionGoto, Goto: "bad"}, {Pattern: "OK"}}},
		{Op: OpSetVar, Var: "r", Value: "ok"},
		{Op: OpGoto, Goto: "end"},
		{Label: "bad", Op: OpSetVar, Var: "r", Value: "bad"},
		{Label: "end", Op: OpSetVar, Var: "done", Value: "1"},
	}}
	res, err = (&Runner{Broker: b2}).Run(context.Background(), "s", m2, Options{})
	if err != nil || res.Vars["r"] != "bad" || res.Vars["done"] != "1" {
		t.Fatal(err, res.Vars)
	}
}

func TestTimeoutsWithFakeClock(t *testing.T) {
	fc := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	b := macrotest.New()
	m := &Macro{Steps: []Step{
		{Op: OpWaitFor, Pattern: "never", Timeout: ms(5 * time.Second), OnTimeout: "continue"},
		{Op: OpWaitFor, Pattern: "never", Timeout: ms(5 * time.Second), OnTimeout: "goto:t"},
		{Op: OpFail, Message: "not reached"},
		{Label: "t", Op: OpWaitFor, Pattern: "never"}, // uses DefaultTimeout 7s
	}, DefaultTimeout: ms(7 * time.Second)}
	r := &Runner{Broker: b, Clock: fc}
	type out struct {
		res *Result
		err error
	}
	ch := make(chan out, 1)
	go func() {
		res, err := r.Run(context.Background(), "s", m, Options{})
		ch <- out{res, err}
	}()
	// timers: max-duration + step timer
	for _, d := range []time.Duration{5 * time.Second, 5 * time.Second, 7 * time.Second} {
		if err := fc.BlockUntil(context.Background(), 2); err != nil {
			t.Fatal(err)
		}
		fc.Advance(d)
	}
	o := <-ch
	if !errors.Is(o.err, ErrTimeout) || o.res.FailedStep != 3 {
		t.Fatalf("%v %+v", o.err, o.res)
	}
}

func TestMaxDurationAndCancel(t *testing.T) {
	fc := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	m := &Macro{MaxDuration: ms(time.Minute), Steps: []Step{{Op: OpSleep, Duration: ms(time.Hour)}}}
	r := &Runner{Broker: macrotest.New(), Clock: fc}
	ch := make(chan error, 1)
	go func() { _, err := r.Run(context.Background(), "s", m, Options{}); ch <- err }()
	_ = fc.BlockUntil(context.Background(), 2)
	fc.Advance(time.Minute)
	if err := <-ch; !errors.Is(err, ErrTimeout) || !strings.Contains(err.Error(), "max duration") {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	ch2 := make(chan *Result, 1)
	go func() { res, _ := r.Run(ctx, "s", m, Options{}); ch2 <- res }()
	_ = fc.BlockUntil(context.Background(), 2)
	cancel()
	if res := <-ch2; res.Status != StatusCancelled {
		t.Fatalf("%+v", res)
	}
}

func TestSleepCollectsOutputAndSetVarFromCapture(t *testing.T) {
	b := macrotest.New()
	b.On("s", macrotest.Rule{Match: "get", Reply: []string{"mgmt ip 192.0.2.44 mask 255.255.255.0\n"}})
	m := &Macro{Steps: []Step{
		{Op: OpSend, Text: "get", Newline: bp(false)},
		{Op: OpSleep, Duration: ms(10 * time.Millisecond)},
		{Op: OpWaitFor, Pattern: `ip (?P<ip>[0-9.]+) mask ([0-9.]+)`, Regex: true},
		{Op: OpSetVar, Var: "ip", Group: "ip"},
		{Op: OpSetVar, Var: "mask", Group: "2"},
		{Op: OpSetVar, Var: "first"},
	}}
	res, err := (&Runner{Broker: b}).Run(context.Background(), "s", m, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Vars["ip"] != "192.0.2.44" || res.Vars["mask"] != "255.255.255.0" || res.Vars["first"] != "192.0.2.44" {
		t.Fatalf("%+v", res.Vars)
	}
	if b.SentData("s")[0] != "get" {
		t.Fatal("newline should be suppressed")
	}
	// set_var with no previous match fails; bad group fails at runtime
	m2 := &Macro{Steps: []Step{{Op: OpSetVar, Var: "x"}}}
	if _, err := (&Runner{Broker: b}).Run(context.Background(), "s", m2, Options{}); err == nil {
		t.Fatal("want error")
	}
}

func TestApprovalFlow(t *testing.T) {
	apErr := &contracts.Error{Code: contracts.ErrApprovalRequired, Message: "queued", Details: map[string]any{"approval_id": "ap1"}}
	mk := func() *macrotest.Broker {
		b := macrotest.New()
		b.On("s", macrotest.Rule{Match: "erase", Err: apErr})
		return b
	}
	m := &Macro{Steps: []Step{{Op: OpSend, Text: "erase startup-config"}}}
	cases := []struct {
		name    string
		waiter  ApprovalWaiter
		wantErr error
	}{
		{"approved", waiterFunc(func(ctx context.Context, id string) (contracts.ApprovalState, error) {
			return contracts.ApprovalApproved, nil
		}), nil},
		{"denied", waiterFunc(func(ctx context.Context, id string) (contracts.ApprovalState, error) {
			return contracts.ApprovalDenied, nil
		}), ErrApprovalDenied},
		{"error", waiterFunc(func(ctx context.Context, id string) (contracts.ApprovalState, error) {
			return "", errors.New("boom")
		}), ErrApprovalDenied},
		{"no waiter", nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := &Runner{Broker: mk(), Approvals: c.waiter}
			res, err := r.Run(context.Background(), "s", m, Options{})
			if c.name == "no waiter" {
				var ce *contracts.Error
				if !errors.As(err, &ce) || ce.Code != contracts.ErrApprovalRequired {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, c.wantErr) && !(c.wantErr == nil && err == nil) {
				t.Fatalf("err=%v", err)
			}
			if c.wantErr == nil && !strings.Contains(res.Transcript[len(res.Transcript)-1].Text, "approved") {
				t.Fatalf("%+v", res.Transcript)
			}
		})
	}
	// Approval wait timeout with output arriving during the wait.
	fc := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	b := mk()
	blocking := waiterFunc(func(ctx context.Context, id string) (contracts.ApprovalState, error) {
		<-ctx.Done()
		return "", ctx.Err()
	})
	r := &Runner{Broker: b, Approvals: blocking, Clock: fc}
	ch := make(chan error, 1)
	go func() {
		_, err := r.Run(context.Background(), "s", m, Options{ApprovalTimeout: time.Minute})
		ch <- err
	}()
	_ = fc.BlockUntil(context.Background(), 2)
	b.Emit("s", "pending...")
	fc.Advance(time.Minute)
	if err := <-ch; !errors.Is(err, ErrApprovalDenied) || !strings.Contains(err.Error(), "not decided") {
		t.Fatal(err)
	}
	// Session closes while waiting for approval.
	b2 := mk()
	r2 := &Runner{Broker: b2, Approvals: blocking}
	go func() {
		for b2.Subscribers("s") == 0 || len(b2.Sent()) == 0 {
			time.Sleep(time.Millisecond)
		}
		b2.EmitEvent("s", contracts.SessionEvent{Type: contracts.EvClosed})
	}()
	if _, err := r2.Run(context.Background(), "s", m, Options{}); !errors.Is(err, ErrSessionClosed) {
		t.Fatal(err)
	}
	// Approval without id
	b3 := macrotest.New()
	b3.On("s", macrotest.Rule{Err: &contracts.Error{Code: contracts.ErrApprovalRequired}})
	if _, err := (&Runner{Broker: b3, Approvals: cases[0].waiter}).Run(context.Background(), "s", m, Options{}); err == nil {
		t.Fatal("want error")
	}
	// Parent cancelled while waiting
	ctx, cancel := context.WithCancel(context.Background())
	b4 := mk()
	b4.OnSend = func(string, string) error { cancel(); return nil }
	if _, err := (&Runner{Broker: b4, Approvals: blocking}).Run(ctx, "s", m, Options{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	// Waiter returns an error after parent cancellation.
	ctx5, cancel5 := context.WithCancel(context.Background())
	b5 := mk()
	w5 := waiterFunc(func(ctx context.Context, id string) (contracts.ApprovalState, error) {
		cancel5()
		return "", errors.New("gone")
	})
	if _, err := (&Runner{Broker: b5, Approvals: w5}).Run(ctx5, "s", m, Options{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

type waiterFunc func(ctx context.Context, id string) (contracts.ApprovalState, error)

func (f waiterFunc) WaitApproval(ctx context.Context, id string) (contracts.ApprovalState, error) {
	return f(ctx, id)
}

func TestRiskBlockedAndSendErrors(t *testing.T) {
	b := macrotest.New()
	b.On("s", macrotest.Rule{Err: &contracts.Error{Code: contracts.ErrRiskBlocked, Message: "factory reset"}})
	_, err := (&Runner{Broker: b}).Run(context.Background(), "s", &Macro{Steps: []Step{{Op: OpSend, Text: "execute factoryreset"}}}, Options{})
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrRiskBlocked {
		t.Fatal(err)
	}
	b2 := macrotest.New()
	b2.AttachErr = errors.New("no session")
	if _, err := (&Runner{Broker: b2}).Run(context.Background(), "s", &Macro{Steps: []Step{{Op: OpSend, Text: "x"}}}, Options{}); err == nil || !strings.Contains(err.Error(), "attach") {
		t.Fatal(err)
	}
}

func TestSessionEvents(t *testing.T) {
	b := macrotest.New()
	b.OnSend = func(sid, data string) error {
		go func() {
			b.EmitEvent(sid, contracts.SessionEvent{Type: contracts.EvGap, Count: 3})
			b.EmitEvent(sid, contracts.SessionEvent{Type: contracts.EvDeviceGone})
			b.EmitEvent(sid, contracts.SessionEvent{Type: contracts.EvLockChanged})
			b.Emit(sid, "ok")
		}()
		return nil
	}
	m := &Macro{Steps: []Step{{Op: OpSend, Text: "x"}, {Op: OpWaitFor, Pattern: "ok", Timeout: ms(time.Second)}}}
	res, err := (&Runner{Broker: b}).Run(context.Background(), "s", m, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var sawGap, sawGone bool
	for _, e := range res.Transcript {
		sawGap = sawGap || (e.Kind == EntryEvent && strings.Contains(e.Text, "3 frames lost"))
		sawGone = sawGone || (e.Kind == EntryEvent && e.Text == "device_gone")
	}
	if !sawGap || !sawGone {
		t.Fatalf("%+v", res.Transcript)
	}
	// closed event fails the wait
	b2 := macrotest.New()
	b2.OnSend = func(sid, _ string) error {
		go b2.EmitEvent(sid, contracts.SessionEvent{Type: contracts.EvClosed})
		return nil
	}
	if _, err := (&Runner{Broker: b2}).Run(context.Background(), "s", m, Options{}); !errors.Is(err, ErrSessionClosed) {
		t.Fatal(err)
	}
	// closed channel fails the wait; nil event is ignored
	b3 := macrotest.New()
	b3.OnSend = func(sid, _ string) error {
		go func() {
			b3.EmitEvent(sid, contracts.SessionEvent{})
			b3.CloseSubs(sid)
		}()
		return nil
	}
	if _, err := (&Runner{Broker: b3}).Run(context.Background(), "s", m, Options{}); !errors.Is(err, ErrSessionClosed) {
		t.Fatal(err)
	}
}

func TestNilEventFrame(t *testing.T) {
	rn := &run{res: &Result{}, clk: clock.Real{}, tmax: 100}
	if err := rn.handle(contracts.Frame{Dir: contracts.DirEvent}); err != nil {
		t.Fatal(err)
	}
	if err := rn.handle(contracts.Frame{Dir: contracts.DirTX, Data: []byte("x")}); err != nil || len(rn.res.Transcript) != 0 {
		t.Fatal("tx frames ignored")
	}
}

func TestBufferBoundAndTranscript(t *testing.T) {
	b := macrotest.New()
	big := strings.Repeat("x", 300)
	b.On("s", macrotest.Rule{Reply: []string{big, big, "pass=hunter2 END"}})
	m := &Macro{Steps: []Step{
		{Op: OpSend, Text: "login ${vars.pw}", Secret: true},
		{Op: OpWaitFor, Pattern: "END", Timeout: ms(time.Second)},
		{Op: OpSend, Text: "echo ${vars.pw}"},
	}}
	r := &Runner{Broker: b, MatchBuffer: 100, TranscriptMax: 500}
	res, err := r.Run(context.Background(), "s", m, Options{Vars: map[string]string{"pw": "hunter2"}, Redact: []string{"hunter2", ""}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated {
		t.Fatal("transcript should be truncated")
	}
	for _, e := range res.Transcript {
		if strings.Contains(e.Text, "hunter2") {
			t.Fatalf("secret leaked: %q", e.Text)
		}
	}
	if res.Transcript[0].Kind != EntryTX || res.Transcript[0].Text != "***" {
		t.Fatalf("%+v", res.Transcript[0])
	}
	if got := b.SentData("s"); got[0] != "login hunter2\r" {
		t.Fatal(got)
	}
	// sliding window: a pattern spanning older-than-window output never matches
	rn := &run{bufMax: 10, res: &Result{}, clk: clock.Real{}, tmax: 1000}
	_ = rn.handle(contracts.Frame{Dir: contracts.DirRX, Data: []byte("ABCDEFGHIJKLMNOP")})
	if string(rn.buf) != "GHIJKLMNOP" {
		t.Fatalf("buf %q", rn.buf)
	}
}

func TestErrorRedaction(t *testing.T) {
	b := macrotest.New()
	m := &Macro{Steps: []Step{{Op: OpFail, Message: "pw=${vars.pw}"}}}
	res, err := (&Runner{Broker: b}).Run(context.Background(), "s", m, Options{Vars: map[string]string{"pw": "s3cret"}, Redact: []string{"s3cret"}})
	if err == nil || strings.Contains(res.Error, "s3cret") || !strings.Contains(res.Error, "pw=***") {
		t.Fatal(res.Error)
	}
	m2 := &Macro{Steps: []Step{{Op: OpFail, Message: "${missing}"}}}
	res, _ = (&Runner{Broker: b}).Run(context.Background(), "s", m2, Options{})
	if !strings.Contains(res.Error, "${missing}") {
		t.Fatal(res.Error)
	}
}

func TestRenderErrors(t *testing.T) {
	b := macrotest.New()
	for _, m := range []*Macro{
		{Steps: []Step{{Op: OpSend, Text: "${missing}"}}},
		{Steps: []Step{{Op: OpWaitFor, Pattern: "${missing}"}}},
		{Steps: []Step{{Op: OpSetVar, Var: "x", Value: "${missing}"}}},
		{Steps: []Step{{Op: OpWaitFor, Pattern: "${vars.re}", Regex: true}}, Vars: map[string]string{"re": "("}},
	} {
		if _, err := (&Runner{Broker: b}).Run(context.Background(), "s", m, Options{}); err == nil {
			t.Fatalf("want error for %+v", m.Steps[0])
		}
	}
	// capture group invalid at runtime (pattern templated)
	b.On("s", macrotest.Rule{Reply: []string{"abc"}})
	m := &Macro{Vars: map[string]string{"re": "a(b)c"}, Steps: []Step{
		{Op: OpSend, Text: "x"},
		{Op: OpWaitFor, Pattern: "${vars.re}", Regex: true, Var: "v", Group: "5"},
	}}
	if _, err := (&Runner{Broker: b}).Run(context.Background(), "s", m, Options{}); err == nil || !strings.Contains(err.Error(), "group") {
		t.Fatal(err)
	}
	m.Steps[1].Var = ""
	m.Steps = append(m.Steps, Step{Op: OpSetVar, Var: "v", Group: "zz"})
	b.On("s", macrotest.Rule{Reply: []string{"abc"}})
	if _, err := (&Runner{Broker: b}).Run(context.Background(), "s", m, Options{}); err == nil {
		t.Fatal("want error")
	}
}

func TestTransitionLimit(t *testing.T) {
	m := &Macro{Steps: []Step{{Label: "a", Op: OpGoto, Goto: "a"}}}
	if _, err := (&Runner{Broker: macrotest.New()}).Run(context.Background(), "s", m, Options{}); !errors.Is(err, ErrTooManySteps) {
		t.Fatal(err)
	}
	b := macrotest.New()
	b.On("s", macrotest.Rule{Reply: []string{"more"}})
	m2 := &Macro{Steps: []Step{
		{Op: OpSend, Text: "x"},
		{Op: OpExpectAny, Cases: []Case{{Pattern: "more", Action: ActionSend, Send: "y"}}},
	}}
	if _, err := (&Runner{Broker: b}).Run(context.Background(), "s", m2, Options{}); !errors.Is(err, ErrTooManySteps) {
		t.Fatal(err)
	}
	b2 := macrotest.New()
	b2.On("s", macrotest.Rule{Match: "x", Reply: []string{"more"}})
	b2.On("s", macrotest.Rule{Match: "y", Err: errors.New("tx failed")})
	m2.Steps[1].Cases[0].Send = "y"
	if _, err := (&Runner{Broker: b2}).Run(context.Background(), "s", m2, Options{}); err == nil || !strings.Contains(err.Error(), "tx failed") {
		t.Fatal(err)
	}
}

func TestVendorMismatchAndValidation(t *testing.T) {
	m := &Macro{Vendor: "fortinet", Steps: []Step{{Op: OpSend, Text: "x"}}}
	res, err := (&Runner{Broker: macrotest.New()}).Run(context.Background(), "s", m, Options{Vendor: "cisco"})
	if !errors.Is(err, ErrVendorMismatch) || res.Status != StatusFailed {
		t.Fatal(err)
	}
	if _, err := (&Runner{Broker: macrotest.New()}).Run(context.Background(), "s", m, Options{Vendor: "Fortinet"}); err != nil {
		t.Fatal(err)
	}
	if _, err := (&Runner{Broker: macrotest.New()}).Run(context.Background(), "s", &Macro{}, Options{}); err == nil {
		t.Fatal("invalid macro should fail")
	}
}

func TestValidate(t *testing.T) {
	ok := Step{Op: OpSend, Text: "x"}
	many := make([]Step, MaxSteps+1)
	for i := range many {
		many[i] = ok
	}
	cases := []struct {
		name string
		m    Macro
		want string
	}{
		{"empty", Macro{}, "no steps"},
		{"too many", Macro{Steps: many}, "more than"},
		{"neg timeout", Macro{DefaultTimeout: -1, Steps: []Step{ok}}, "negative timeout"},
		{"bad var", Macro{Vars: map[string]string{"1x": ""}, Steps: []Step{ok}}, "bad variable"},
		{"dup label", Macro{Steps: []Step{{Label: "a", Op: OpSend}, {Label: "a", Op: OpSend}}}, "duplicate label"},
		{"bad tmpl", Macro{Steps: []Step{{Op: OpSend, Text: "${"}}}, "template"},
		{"sleep", Macro{Steps: []Step{{Op: OpSleep}}}, "positive duration"},
		{"neg dur", Macro{Steps: []Step{{Op: OpSleep, Duration: -1}}}, "negative duration"},
		{"empty pat", Macro{Steps: []Step{{Op: OpWaitFor}}}, "empty pattern"},
		{"bad regex", Macro{Steps: []Step{{Op: OpWaitFor, Pattern: "(", Regex: true}}}, "regex"},
		{"bad group", Macro{Steps: []Step{{Op: OpWaitFor, Pattern: "(a)", Regex: true, Group: "3"}}}, "capture group"},
		{"bad group name", Macro{Steps: []Step{{Op: OpWaitFor, Pattern: "(a)", Regex: true, Group: "nm"}}}, "capture group"},
		{"bad wait var", Macro{Steps: []Step{{Op: OpWaitFor, Pattern: "a", Var: "a-b"}}}, "bad variable"},
		{"bad ontimeout", Macro{Steps: []Step{{Op: OpWaitFor, Pattern: "a", OnTimeout: "explode"}}}, "on_timeout"},
		{"ontimeout label", Macro{Steps: []Step{{Op: OpWaitFor, Pattern: "a", OnTimeout: "goto:nope"}}}, "unknown label"},
		{"no cases", Macro{Steps: []Step{{Op: OpExpectAny}}}, "needs cases"},
		{"case goto", Macro{Steps: []Step{{Op: OpExpectAny, Cases: []Case{{Pattern: "a", Action: ActionGoto, Goto: "x"}}}}}, "unknown label"},
		{"case send", Macro{Steps: []Step{{Op: OpExpectAny, Cases: []Case{{Pattern: "a", Action: ActionSend, Send: "${"}}}}}, "template"},
		{"case action", Macro{Steps: []Step{{Op: OpExpectAny, Cases: []Case{{Pattern: "a", Action: "dance"}}}}}, "case action"},
		{"setvar", Macro{Steps: []Step{{Op: OpSetVar}}}, "valid var"},
		{"fail tmpl", Macro{Steps: []Step{{Op: OpFail, Message: "${"}}}, "template"},
		{"goto", Macro{Steps: []Step{{Op: OpGoto, Goto: "z"}}}, "unknown label"},
		{"op", Macro{Steps: []Step{{Op: "jump"}}}, "unknown op"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.m.Validate()
			var ve *ValidationError
			if !errors.As(err, &ve) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	good := Macro{Steps: []Step{
		{Label: "s", Op: OpWaitFor, Pattern: "(?P<x>a)", Regex: true, Group: "x", OnTimeout: "goto:s"},
		{Op: OpWaitFor, Pattern: "${vars.p}", Regex: true},
		{Op: OpExpectAny, OnTimeout: "continue", Cases: []Case{{Pattern: "a", Action: ActionContinue}, {Pattern: "b", Action: ActionFail}, {Pattern: "c", Action: ActionSend, Send: "q"}, {Pattern: "d", Action: ActionGoto, Goto: "s"}}},
	}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestParse(t *testing.T) {
	y := `
id: reboot
name: Reboot and wait
vendor: fortinet
default_timeout: 2m
steps:
  - op: send
    text: execute reboot
  - op: expect_any
    cases:
      - pattern: "(y/n)"
        action: send
        send: "y"
      - pattern: "login:"
`
	m, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != "reboot" || time.Duration(m.DefaultTimeout) != 2*time.Minute || len(m.Steps[1].Cases) != 2 {
		t.Fatalf("%+v", m)
	}
	if _, err := Parse([]byte(`{"id":"x","steps":[]}`)); err == nil {
		t.Fatal("invalid should fail")
	}
	if _, err := Parse([]byte(`{"bogus":1}`)); err == nil {
		t.Fatal("unknown field should fail")
	}
}

func TestRunGroup(t *testing.T) {
	b := macrotest.New()
	var inflight, peak atomic.Int32
	var mu sync.Mutex
	b.OnSend = func(sid, data string) error {
		n := inflight.Add(1)
		mu.Lock()
		if n > peak.Load() {
			peak.Store(n)
		}
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		inflight.Add(-1)
		return nil
	}
	var targets []Target
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		targets = append(targets, Target{DeviceID: "dev-" + id, SessionID: id, Vendor: "fortinet"})
	}
	targets[2].Vendor = "cisco"
	m := &Macro{Vendor: "fortinet", Steps: []Step{{Op: OpSend, Text: "get system status"}}}
	res := (&Runner{Broker: b}).RunGroup(context.Background(), targets, m, Options{}, 2)
	if len(res) != 5 {
		t.Fatal(len(res))
	}
	for i, r := range res {
		if r.Target.SessionID != targets[i].SessionID {
			t.Fatal("order")
		}
		if i == 2 {
			if !errors.Is(r.Err, ErrVendorMismatch) {
				t.Fatal(r.Err)
			}
			continue
		}
		if r.Err != nil || r.Result.Status != StatusSucceeded {
			t.Fatal(r.Err)
		}
	}
	if peak.Load() > 2 {
		t.Fatalf("parallelism exceeded: %d", peak.Load())
	}
	// distinct client ids per target
	ids := map[string]bool{}
	for _, p := range b.Attaches() {
		ids[p.ClientID] = true
	}
	if len(ids) != 4 { // the vendor-mismatched target never attaches
		t.Fatalf("client ids %v", ids)
	}
	// cancelled context: remaining targets are cancelled
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res = (&Runner{Broker: macrotest.New()}).RunGroup(ctx, targets, m, Options{}, 0)
	for _, r := range res {
		if r.Result == nil || r.Result.Status == StatusSucceeded {
			t.Fatalf("%+v", r)
		}
	}
}

func TestStripANSI(t *testing.T) {
	cases := map[string]string{
		"plain":                   "plain",
		"\x1b[31mred\x1b[0m":      "red",
		"a\r\nb\tc":               "a\nb\tc",
		"\x1b]0;title\x07x":       "x",
		"\x1b]0;title\x1b\\y":     "y",
		"\x1b]0;t\x1bqz\x07w":     "w",
		"\x1b(Bq":                 "q",
		"\x1b7saved\x1b8":         "saved",
		"\x9b2Jz":                 "z",
		"\x00\x07\x08\x7fok":      "ok",
		"\x1bP1;2qdata\x1b\\ok":   "ok",
		"héllo":                   "héllo",
		"--More--\x1b[8D\x1b[K x": "--More-- x",
	}
	for in, want := range cases {
		if got := StripANSI(in); got != want {
			t.Errorf("%q -> %q want %q", in, got, want)
		}
	}
	// split across writes
	var a ansiStripper
	out := a.Strip(nil, []byte("ab\x1b["))
	out = a.Strip(out, []byte("1;3"))
	out = a.Strip(out, []byte("1mcd"))
	if string(out) != "abcd" {
		t.Fatalf("%q", out)
	}
}

func TestSentCommands(t *testing.T) {
	m := &Macro{Steps: []Step{
		{Op: OpSend, Text: "config ${inputs.iface}"},
		{Op: OpSend, Text: "set pw ${inputs.pw}", Secret: true},
		{Op: OpSend, Text: "show ${steps.x.outputs.y}"},
		{Op: OpExpectAny, Cases: []Case{{Pattern: "y/n", Action: ActionSend, Send: "y"}, {Pattern: "z"}}},
	}}
	got := m.SentCommands(expr.Env{"inputs": map[string]any{"iface": "port1", "pw": "x"}})
	if len(got) != 4 || got[0].Text != "config port1" || !got[1].Secret || !got[2].Unresolved || got[2].Text != "show ${steps.x.outputs.y}" || got[3].Text != "y" {
		t.Fatalf("%+v", got)
	}
}

func TestGroupIndex(t *testing.T) {
	cases := []struct {
		re, g string
		want  int
		err   bool
	}{
		{"abc", "", 0, false}, {"(a)(b)", "", 1, false}, {"(a)(b)", "2", 2, false},
		{"(a)", "-1", 0, true}, {"(?P<n>a)", "n", 1, false}, {"(a)", "zz", 0, true},
	}
	for _, c := range cases {
		got, err := groupIndex(mustRe(c.re), c.g)
		if (err != nil) != c.err || (!c.err && got != c.want) {
			t.Fatalf("%v %v: %d %v", c.re, c.g, got, err)
		}
	}
}

func TestRandomIDAndOutput(t *testing.T) {
	if a, b := randomID(), randomID(); a == b || len(a) != 12 {
		t.Fatal(a, b)
	}
	r := &Result{Transcript: []Entry{{Kind: EntryRX, Text: "a"}, {Kind: EntryTX, Text: "b"}, {Kind: EntryRX, Text: "c"}}}
	if r.Output() != "ac" {
		t.Fatal(r.Output())
	}
}
