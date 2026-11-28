package configmgmt

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func mustCompile(t *testing.T, p Procedure) *compiled {
	t.Helper()
	c, err := compileProcedure(p)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestStripANSIAndCleanLine(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"plain", "hostname R1", "hostname R1"},
		{"csi color", "\x1b[32mgreen\x1b[0m", "green"},
		{"erase line", "abc\x1b[K", "abc"},
		{"osc title", "\x1b]0;title\x07text", "text"},
		{"charset", "\x1b(Btext", "text"},
		{"trailing cr", "line\r", "line"},
		{"cr overwrite", "--More-- \r          \rnext", "next"},
		{"backspace erase", " --More-- \b\b\b\b\b\b\b\b\b\b          \b\b\b\b\b\b\b\b\b\binterface Gi0/1", "interface Gi0/1"},
		{"backspace short line", " --More-- \b\b\b\b\b\b\b\b\b\b          \b\b\b\b\b\b\b\b\b\b!", "!"},
		{"backspace at col 0", "\b\bab", "ab"},
		{"control dropped", "a\x07b\x00c", "abc"},
		{"tab kept", "a\tb", "a\tb"},
		{"invalid utf8", "a\xffb", "a�b"},
		{"del dropped with cr", "x\ry\x7f", "y"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CleanLine(tc.in); got != tc.want {
				t.Errorf("CleanLine(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestStrip(t *testing.T) {
	cisco := mustCompile(t, CiscoIOSProcedure())
	forti := mustCompile(t, FortiGateProcedure())
	junos := mustCompile(t, JunosProcedure())
	startP := CiscoIOSProcedure()
	startP.Capture.StartMarker, startP.Capture.IncludeStart = `^version `, true
	startC := mustCompile(t, startP)
	startX := CiscoIOSProcedure()
	startX.Capture.StartMarker = `^!$`
	startX.Capture.EndMarker, startX.Capture.IncludeEnd = `^end$`, false
	startXC := mustCompile(t, startX)
	noValid := CiscoIOSProcedure()
	noValid.Capture.ValidPattern = ""
	noValidC := mustCompile(t, noValid)

	cases := []struct {
		name     string
		p        *compiled
		cmd, in  string
		want     string
		echo     bool
		valid    bool
		errLine  string
		validErr string
	}{
		{name: "cisco basic", p: cisco, cmd: "show running-config",
			in:   "R1#show running-config\r\nBuilding configuration...\r\n\r\nCurrent configuration : 99 bytes\r\n!\r\nversion 15.2\r\nhostname R1\r\nend\r\n\r\nR1#",
			want: "!\nversion 15.2\nhostname R1\nend\n", echo: true, valid: true},
		{name: "after end marker dropped", p: cisco, cmd: "show running-config",
			in:   "R1#show running-config\r\nhostname R1\r\nend\r\ngarbage\r\nR1#",
			want: "hostname R1\nend\n", echo: true, valid: true},
		{name: "cisco pager", p: cisco, cmd: "show running-config",
			in:   "R1#show running-config\r\nhostname R1\r\n --More-- \b\b\b\b\b\b\b\b\b\b          \b\b\b\b\b\b\b\b\b\b!\r\nend\r\nR1#",
			want: "hostname R1\n!\nend\n", echo: true, valid: true},
		{name: "pager-only line dropped", p: forti, cmd: "show",
			in:   "FGT # show\r\nconfig system global\r\n--More-- \r\n    set x 1\r\nend\r\nFGT # ",
			want: "config system global\n    set x 1\nend\n", echo: true, valid: true},
		{name: "fortigate ansi", p: forti, cmd: "show full-configuration",
			in:   "\x1b[0mFGT-LAB-A # show full-configuration\r\n\x1b[0m#config-version=FGT\r\nconfig system global\r\nend\r\n\r\nFGT-LAB-A # ",
			want: "#config-version=FGT\nconfig system global\nend\n", echo: true, valid: true},
		{name: "inner blank lines kept, trailing dropped", p: forti, cmd: "show",
			in:   "x # show\r\n\r\nconfig a\r\n\r\nend\r\n\r\n\r\nx # \r\n",
			want: "config a\n\nend\n", echo: true, valid: true},
		{name: "mid prompt-like line kept", p: forti, cmd: "show",
			in:   "x # show\r\nconfig a\r\nx # \r\nend\r\nx # ",
			want: "config a\nx # \nend\n", echo: true, valid: true},
		{name: "junos noise", p: junos, cmd: "show configuration | no-more",
			in:   "{master:0}\r\nuser@sw> show configuration | no-more\r\n## Last commit: 2026-11-01\r\nversion 21.4R3;\r\n\r\n{master:0}\r\nuser@sw> ",
			want: "## Last commit: 2026-11-01\nversion 21.4R3;\n", echo: true, valid: true},
		{name: "no echo found keeps content", p: noValidC, cmd: "show running-config",
			in:   strings.Repeat("hostname R1\r\n", 40) + "R1#",
			want: strings.Repeat("hostname R1\n", 40), echo: false, valid: true},
		{name: "short no echo flushes at EOF", p: cisco, cmd: "show running-config",
			in:   "hostname R1\r\nend\r\n",
			want: "hostname R1\nend\n", echo: false, valid: true},
		{name: "error line detected", p: cisco, cmd: "show running-config",
			in:   "R1#show running-config\r\n                 ^\r\n% Invalid input detected at '^' marker.\r\nR1#",
			want: "                 ^\n% Invalid input detected at '^' marker.\n", echo: true, valid: false, errLine: "% Invalid input detected at '^' marker.", validErr: "CLI error"},
		{name: "start marker include", p: startC, cmd: "show running-config",
			in:   "R1#show running-config\r\n!\r\nversion 15.2\r\nhostname R1\r\nend\r\nR1#",
			want: "version 15.2\nhostname R1\nend\n", echo: true, valid: true},
		{name: "start marker exclusive, end exclusive", p: startXC, cmd: "show running-config",
			in:   "R1#show running-config\r\nnoise\r\n!\r\nversion 15.2\r\nhostname R1\r\nend\r\nR1#",
			want: "version 15.2\nhostname R1\n", echo: true, valid: true},
		{name: "empty", p: cisco, cmd: "show running-config", in: "R1#show running-config\r\nR1#",
			want: "", echo: true, valid: false, validErr: "empty"},
		{name: "not a config", p: cisco, cmd: "show running-config", in: "R1#show running-config\r\nfoo\r\nbar\r\nR1#",
			want: "foo\nbar\n", echo: true, valid: false, validErr: "does not look like"},
		{name: "no valid pattern", p: noValidC, cmd: "", in: "foo\nbar\n", want: "foo\nbar\n", valid: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			res, err := Strip(strings.NewReader(tc.in), &out, tc.p, tc.cmd)
			if err != nil {
				t.Fatal(err)
			}
			if out.String() != tc.want {
				t.Errorf("got %q, want %q", out.String(), tc.want)
			}
			if res.EchoFound != tc.echo || res.ValidMatch != tc.valid || res.ErrorLine != tc.errLine {
				t.Errorf("res = %+v", res)
			}
			if res.Bytes != int64(out.Len()) || res.Lines != strings.Count(tc.want, "\n") || len(res.SHA256) != 64 {
				t.Errorf("counters %+v", res)
			}
			verr := res.validate(tc.p)
			if tc.validErr == "" && verr != nil || tc.validErr != "" && (verr == nil || !strings.Contains(verr.Error(), tc.validErr)) {
				t.Errorf("validate = %v, want %q", verr, tc.validErr)
			}
		})
	}
}

func TestStripMinLinesAndLimits(t *testing.T) {
	p := CiscoIOSProcedure()
	p.Capture.MinLines = 5
	c := mustCompile(t, p)
	var out bytes.Buffer
	res, _ := Strip(strings.NewReader("hostname R1\nend\n"), &out, c, "")
	if err := res.validate(c); err == nil || !strings.Contains(err.Error(), "too short") {
		t.Errorf("validate = %v", err)
	}
	// Line too long.
	big := strings.Repeat("x", MaxLineBytes+10)
	if _, err := Strip(strings.NewReader(big), io.Discard, c, ""); errCode(err) != contracts.ErrResourceLimit {
		t.Errorf("long line err = %v", err)
	}
	// Writer failure.
	if _, err := Strip(strings.NewReader("hostname R1\n"), failWriter{}, c, ""); err == nil {
		t.Error("expected write error")
	}
	// Reader failure.
	if _, err := Strip(io.MultiReader(strings.NewReader("a\n"), errReader{}), io.Discard, c, ""); err == nil {
		t.Error("expected read error")
	}
	// Many trailing blank lines exceed the hold buffer and are flushed when content follows.
	in := "hostname R1\n" + strings.Repeat("\n", trailingHold+5) + "end\n"
	out.Reset()
	if _, err := Strip(strings.NewReader(in), &out, c, ""); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "\n") != trailingHold+5+2 {
		t.Errorf("blank lines lost: %d", strings.Count(out.String(), "\n"))
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("io error") }

func TestProcedures(t *testing.T) {
	ctx := context.Background()
	for _, v := range []struct{ in, want string }{
		{"fortinet", "fortinet"}, {"FortiGate", "fortinet"}, {"fortios", "fortinet"},
		{"cisco", "cisco"}, {"Cisco Systems", "cisco"}, {"ios-xe", "cisco"}, {"ios", "cisco"},
		{"juniper", "juniper"}, {"Junos", "juniper"}, {"Juniper Networks", "juniper"},
	} {
		p, err := Builtins().Procedure(ctx, v.in, "")
		if err != nil || p.Vendor != v.want {
			t.Errorf("%s: %v %s", v.in, err, p.Vendor)
		}
	}
	if _, err := Builtins().Procedure(ctx, "acme", ""); errCode(err) != contracts.ErrNotFound {
		t.Errorf("acme: %v", err)
	}
	// All built-ins compile and their prompts match the expected prompts.
	prompts := map[string][]string{
		"fortinet": {"FGT-LAB-A # ", "FGT-LAB-A (interface) # ", "FGT $ ", "FGT (LAN Subnet) # ", "FGT (10.0.0.0/24) # ", "FGT (\"wan1\") # "},
		"cisco":    {"R1#", "R1>", "R1(config)#", "R1(config-if)#", "sw-01.lab(config-line)#"},
		"juniper":  {"user@sw> ", "user@sw# ", "{master:0}user@sw> "},
	}
	for _, mk := range []func() Procedure{FortiGateProcedure, CiscoIOSProcedure, JunosProcedure} {
		c := mustCompile(t, mk())
		for _, pr := range prompts[c.Vendor] {
			if !c.prompt.MatchString(pr) {
				t.Errorf("%s prompt does not match %q", c.Vendor, pr)
			}
		}
		for _, notPrompt := range []string{"    set hostname x", "end", "!", "interface Gi0/1"} {
			if c.prompt.MatchString(notPrompt) {
				t.Errorf("%s prompt matches config line %q", c.Vendor, notPrompt)
			}
		}
	}
}

type stubProvider struct {
	p   Procedure
	err error
}

func (s stubProvider) Procedure(context.Context, string, string) (Procedure, error) {
	return s.p, s.err
}

func TestChainProviders(t *testing.T) {
	ctx := context.Background()
	custom := FortiGateProcedure()
	custom.Platform = "custom"
	ch := ChainProviders(nil, stubProvider{err: contracts.Errf(contracts.ErrNotFound, "x")}, stubProvider{p: custom})
	p, err := ch.Procedure(ctx, "fortinet", "")
	if err != nil || p.Platform != "custom" {
		t.Errorf("chain: %v %+v", err, p.Platform)
	}
	boom := errors.New("boom")
	if _, err := ChainProviders(stubProvider{err: boom}, Builtins()).Procedure(ctx, "cisco", ""); !errors.Is(err, boom) {
		t.Errorf("non-notfound error must stop the chain: %v", err)
	}
	if _, err := ChainProviders(Builtins()).Procedure(ctx, "acme", ""); errCode(err) != contracts.ErrNotFound {
		t.Errorf("err = %v", err)
	}
}

func TestCompileProcedure(t *testing.T) {
	if _, err := compileProcedure(Procedure{}); errCode(err) != contracts.ErrInvalid {
		t.Errorf("no prompt: %v", err)
	}
	for _, mut := range []func(*Procedure){
		func(p *Procedure) { p.Prompt = "(" },
		func(p *Procedure) { p.ErrorPatterns = []string{"["} },
		func(p *Procedure) { p.Confirms = []Confirm{{Pattern: "(", Response: "y"}} },
		func(p *Procedure) { p.Capture.NoisePatterns = []string{"*"} },
		func(p *Procedure) { p.Rollback.OKPattern = "(" },
	} {
		p := CiscoIOSProcedure()
		mut(&p)
		if _, err := compileProcedure(p); errCode(err) != contracts.ErrInvalid {
			t.Errorf("bad regex accepted: %v", err)
		}
	}
	c := mustCompile(t, Procedure{Vendor: "x", Prompt: "#$"})
	if c.LineEnding != "\r" || c.Deploy.DefaultStrategy != StrategyPaste || !c.supports(StrategyPaste) || c.supports(StrategyCommit) {
		t.Errorf("defaults: %+v", c.Procedure)
	}
	if _, bad := c.errorLine("anything"); bad {
		t.Error("no error patterns must never match")
	}
}

func TestTimeoutsDefaults(t *testing.T) {
	d := Timeouts{}.withDefaults()
	if d.Prompt <= 0 || d.Idle <= 0 || d.Capture <= 0 || d.Settle <= 0 {
		t.Errorf("%+v", d)
	}
	k := Timeouts{Prompt: time.Second}.withDefaults()
	if k.Prompt != time.Second {
		t.Error("explicit value overwritten")
	}
}

func TestStrategyAndReasonValid(t *testing.T) {
	for _, s := range []Strategy{StrategyPaste, StrategyMerge, StrategyReplace, StrategyCommit} {
		if !s.valid() {
			t.Error(s)
		}
	}
	if Strategy("x").valid() || Reason("x").valid() || !ReasonPreChange.valid() {
		t.Error("validity")
	}
}

func TestStateMachine(t *testing.T) {
	allowed := []struct{ from, to ChangeState }{
		{StatePreviewed, StateBackingUp}, {StateBackingUp, StateDeploying}, {StateDeploying, StateVerifying},
		{StateVerifying, StateSucceeded}, {StatePreviewed, StateFailed}, {StateBackingUp, StateFailed},
		{StateDeploying, StateFailed}, {StateVerifying, StateFailed}, {StateFailed, StateRollingBack},
		{StateRollingBack, StateRolledBack}, {StateRollingBack, StateRollbackFailed},
	}
	for _, a := range allowed {
		if !CanTransition(a.from, a.to) {
			t.Errorf("%s → %s should be allowed", a.from, a.to)
		}
	}
	denied := []struct{ from, to ChangeState }{
		{StatePreviewed, StateDeploying}, {StateBackingUp, StateVerifying}, {StateSucceeded, StateFailed},
		{StateRolledBack, StateRollingBack}, {StateFailed, StateSucceeded}, {StateDeploying, StateRollingBack},
		{StateRollbackFailed, StateRolledBack},
	}
	for _, d := range denied {
		if CanTransition(d.from, d.to) {
			t.Errorf("%s → %s should be denied", d.from, d.to)
		}
	}
	for _, s := range []ChangeState{StateSucceeded, StateRolledBack, StateRollbackFailed} {
		if !s.Terminal() {
			t.Error(s)
		}
	}
	if StateFailed.Terminal() || StateDeploying.Terminal() {
		t.Error("failed/deploying are not terminal")
	}
	c := &Change{ID: "chg_x", State: StatePreviewed}
	now := time.Now()
	if err := c.transition(now, StateDeploying, "skip"); errCode(err) != contracts.ErrConflict {
		t.Errorf("illegal transition: %v", err)
	}
	if err := c.transition(now, StateFailed, "boom"); err != nil || c.State != StateFailed || c.Events[len(c.Events)-1].Level != "error" {
		t.Errorf("transition: %v %+v", err, c.Events)
	}
}

func TestChangeEventsBounded(t *testing.T) {
	c := &Change{ID: "chg_x", State: StatePreviewed}
	now := time.Now()
	c.event(now, "info", "created", nil)
	for i := 0; i < MaxChangeEvents+50; i++ {
		c.event(now, "info", "e", nil)
	}
	if len(c.Events) != MaxChangeEvents || c.EventsDropped != 51 || c.Events[0].Message != "created" {
		t.Errorf("len=%d dropped=%d first=%q", len(c.Events), c.EventsDropped, c.Events[0].Message)
	}
	c.Deploy, c.Verify, c.Rollback = &DeployResult{}, &VerifyResult{Checks: []CheckResult{{}}}, &RollbackResult{Commands: []string{"x"}}
	cp := c.clone()
	cp.Events[0].Message = "changed"
	cp.Verify.Checks[0].OK = true
	cp.Rollback.Commands[0] = "y"
	if c.Events[0].Message != "created" || c.Verify.Checks[0].OK || c.Rollback.Commands[0] != "x" {
		t.Error("clone shares memory")
	}
}

func TestFSConfigStore(t *testing.T) {
	ctx := context.Background()
	s, err := NewFSConfigStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return ts }
	m1, err := s.Put(ctx, ConfigMeta{DeviceID: "dev-1", Vendor: "cisco", Reason: ReasonManual}, strings.NewReader("a\nb\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m1.Size != 4 || m1.Lines != 2 || m1.SHA256 == "" || m1.ID != "dev-1~20261101T100000.000000000Z-manual" || m1.Path != "configs/dev-1/20261101T100000.000000000Z-manual.conf" {
		t.Errorf("meta %+v", m1)
	}
	// Same timestamp → unique suffix; no trailing newline counts a line.
	m2, err := s.Put(ctx, ConfigMeta{DeviceID: "dev-1", Reason: ReasonManual, CapturedAt: ts}, strings.NewReader("a\nb"))
	if err != nil || m2.ID != "dev-1~20261101T100000.000000000Z-manual-2" || m2.Lines != 2 {
		t.Errorf("m2 %+v %v", m2, err)
	}
	m3, _ := s.Put(ctx, ConfigMeta{DeviceID: "dev-1", Reason: ReasonCandidate, CapturedAt: ts.Add(time.Hour)}, strings.NewReader("c\n"))
	m4, _ := s.Put(ctx, ConfigMeta{DeviceID: "dev-2", Reason: ReasonPreChange, CapturedAt: ts.Add(2 * time.Hour)}, strings.NewReader("d\n"))

	got, err := s.Get(ctx, m1.ID)
	if err != nil || got.SHA256 != m1.SHA256 {
		t.Errorf("get %v", err)
	}
	rc, err := s.Open(ctx, m1.ID)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rc)
	rc.Close()
	if string(b) != "a\nb\n" {
		t.Errorf("content %q", b)
	}
	latest, err := s.Latest(ctx, "dev-1")
	if err != nil || latest.ID != m2.ID {
		t.Errorf("latest must skip candidates: %v %s", err, latest.ID)
	}
	if _, err := s.Latest(ctx, "dev-9"); errCode(err) != contracts.ErrNotFound {
		t.Errorf("latest unknown: %v", err)
	}
	all, _ := s.List(ctx, "", "", 0)
	if len(all.Items) != 4 || all.Items[0].ID != m4.ID || all.Items[1].ID != m3.ID {
		t.Errorf("list order: %v", ids(all.Items))
	}
	p1, _ := s.List(ctx, "dev-1", "", 2)
	if len(p1.Items) != 2 || p1.NextCursor == "" {
		t.Fatalf("page1 %v %q", ids(p1.Items), p1.NextCursor)
	}
	p2, _ := s.List(ctx, "dev-1", p1.NextCursor, 2)
	if len(p2.Items) != 1 || p2.NextCursor != "" || p2.Items[0].ID != m1.ID {
		t.Errorf("page2 %v", ids(p2.Items))
	}
	if p, _ := s.List(ctx, "dev-1", "unknown-cursor", 2); len(p.Items) != 0 {
		t.Error("unknown cursor yields empty page")
	}
	if _, err := s.List(ctx, "../etc", "", 0); errCode(err) != contracts.ErrInvalid {
		t.Errorf("list invalid device: %v", err)
	}
	if p, _ := s.List(ctx, "nodev", "", 0); len(p.Items) != 0 {
		t.Error("missing device dir is empty")
	}
	for _, bad := range []string{"", "x", "../x~y", "dev-1~../../etc", "dev-1~a/b", "dev-1~nope"} {
		if _, err := s.Get(ctx, bad); errCode(err) != contracts.ErrNotFound {
			t.Errorf("get %q: %v", bad, err)
		}
		if _, err := s.Open(ctx, bad); err == nil {
			t.Errorf("open %q succeeded", bad)
		}
	}
	if _, err := s.Put(ctx, ConfigMeta{DeviceID: "../x", Reason: ReasonManual}, strings.NewReader("")); errCode(err) != contracts.ErrInvalid {
		t.Error("bad device accepted")
	}
	if _, err := s.Put(ctx, ConfigMeta{DeviceID: "x", Reason: "bogus"}, strings.NewReader("")); errCode(err) != contracts.ErrInvalid {
		t.Error("bad reason accepted")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.Put(cctx, ConfigMeta{DeviceID: "x", Reason: ReasonManual}, strings.NewReader("abc")); err == nil {
		t.Error("cancelled put succeeded")
	}
	// Corrupt metadata is skipped in listings.
	os.WriteFile(filepath.Join(s.root, "dev-2", "zzz.json"), []byte("{bad"), 0o644)
	if p, _ := s.List(ctx, "dev-2", "", 0); len(p.Items) != 1 {
		t.Errorf("corrupt metadata not skipped: %d", len(p.Items))
	}
	if _, err := s.Get(ctx, "dev-2~zzz"); err == nil || errCode(err) == contracts.ErrNotFound {
		t.Errorf("corrupt get: %v", err)
	}
	if !strings.HasPrefix(s.TempDir(), s.root) {
		t.Error("temp dir must be inside the store root")
	}
}

func ids(ms []ConfigMeta) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.ID)
	}
	return out
}

func TestValidDeviceID(t *testing.T) {
	for id, ok := range map[string]bool{"r1": true, "FGT-LAB-A": true, "a.b_c-d": true, "": false, "../x": false, ".x": false, "a/b": false, "a..b": false, "a~b": false, strings.Repeat("a", 129): false} {
		if ValidDeviceID(id) != ok {
			t.Errorf("%q", id)
		}
	}
}

func TestFileChangeStore(t *testing.T) {
	ctx := context.Background()
	s, err := NewFileChangeStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var made []*Change
	for i := 0; i < 5; i++ {
		dev := "a"
		if i%2 == 1 {
			dev = "b"
		}
		c := &Change{ID: newID("chg_"), DeviceID: dev, State: StatePreviewed}
		if err := s.Create(ctx, c); err != nil {
			t.Fatal(err)
		}
		made = append(made, c)
		time.Sleep(time.Millisecond)
	}
	if err := s.Create(ctx, made[0]); errCode(err) != contracts.ErrConflict {
		t.Errorf("dup create: %v", err)
	}
	if err := s.Create(ctx, &Change{ID: "bad"}); errCode(err) != contracts.ErrInvalid {
		t.Errorf("bad id: %v", err)
	}
	made[0].State = StateFailed
	if err := s.Update(ctx, made[0]); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, &Change{ID: "bad"}); errCode(err) != contracts.ErrNotFound {
		t.Error(err)
	}
	if err := s.Update(ctx, &Change{ID: newID("chg_")}); errCode(err) != contracts.ErrNotFound {
		t.Error(err)
	}
	got, err := s.Get(ctx, made[0].ID)
	if err != nil || got.State != StateFailed {
		t.Errorf("get %v %v", err, got)
	}
	if _, err := s.Get(ctx, "nope"); errCode(err) != contracts.ErrNotFound {
		t.Error(err)
	}
	if _, err := s.Get(ctx, newID("chg_")); errCode(err) != contracts.ErrNotFound {
		t.Error(err)
	}
	all, _ := s.List(ctx, "", "", 0)
	if len(all.Items) != 5 || all.Items[0].ID != made[4].ID {
		t.Errorf("list %d", len(all.Items))
	}
	pa, _ := s.List(ctx, "a", "", 2)
	if len(pa.Items) != 2 || pa.NextCursor == "" || pa.Items[0].DeviceID != "a" {
		t.Errorf("page a %+v", pa.NextCursor)
	}
	pa2, _ := s.List(ctx, "a", pa.NextCursor, 2)
	if len(pa2.Items) != 1 || pa2.Items[0].ID != made[0].ID {
		t.Errorf("page a2 %d", len(pa2.Items))
	}
}

func TestPageBounds(t *testing.T) {
	if pageBounds(0) != defaultPageSize || pageBounds(10) != 10 || pageBounds(10000) != maxPageSize {
		t.Error("page bounds")
	}
}

func TestLineDiffer(t *testing.T) {
	ctx := context.Background()
	d := LineDiffer{}
	r, err := d.Diff(ctx, "old", strings.NewReader("a\nb\nc\n"), "new", strings.NewReader("a\nb\nc\n"))
	if err != nil || r.Unified != "" || r.Unchanged != 3 || r.Added+r.Removed != 0 {
		t.Errorf("identical: %+v %v", r, err)
	}
	r, _ = d.Diff(ctx, "old", strings.NewReader("a\nb\nc\nd\n"), "new", strings.NewReader("a\nB\nc\nd\ne\n"))
	want := "--- old\n+++ new\n@@ -1,4 +1,5 @@\n a\n-b\n+B\n c\n d\n+e\n"
	if r.Unified != want || r.Added != 2 || r.Removed != 1 || r.Unchanged != 3 {
		t.Errorf("diff:\n%s\n%+v", r.Unified, r)
	}
	// Two separate hunks.
	var a, b []string
	for i := 0; i < 30; i++ {
		a = append(a, "l"+string(rune('a'+i%26))+strings.Repeat("x", i))
	}
	b = append(b, a...)
	b[2], b[25] = "changed1", "changed2"
	r, _ = d.Diff(ctx, "o", strings.NewReader(strings.Join(a, "\n")), "n", strings.NewReader(strings.Join(b, "\n")))
	if strings.Count(r.Unified, "@@ -") != 2 || r.Added != 2 || r.Removed != 2 {
		t.Errorf("hunks:\n%s", r.Unified)
	}
	// Approximate (LCS table too large).
	r, _ = LineDiffer{MaxCells: 4}.Diff(ctx, "o", strings.NewReader("x\ny\nz\n"), "n", strings.NewReader("z\ny\nw\n"))
	if !r.Approximate || r.Added != 1 || r.Removed != 1 {
		t.Errorf("approx %+v", r)
	}
	// Too large.
	r, _ = LineDiffer{MaxBytes: 4}.Diff(ctx, "o", strings.NewReader("123456\n"), "n", strings.NewReader("1\n"))
	if !r.Approximate || !r.Truncated {
		t.Errorf("too big %+v", r)
	}
	// Truncated output.
	r, _ = LineDiffer{MaxOutput: 20}.Diff(ctx, "o", strings.NewReader(""), "n", strings.NewReader(strings.Repeat("added line\n", 50)))
	if !r.Truncated || r.Added != 50 {
		t.Errorf("trunc %+v", r)
	}
	// nil old (no base).
	r, _ = d.Diff(ctx, "o", nil, "n", strings.NewReader("a\n"))
	if r.Added != 1 {
		t.Errorf("nil old %+v", r)
	}
	// Read error.
	if _, err := d.Diff(ctx, "o", errReader{}, "n", strings.NewReader("")); err == nil {
		t.Error("expected error")
	}
	if _, err := d.Diff(ctx, "o", strings.NewReader(""), "n", errReader{}); err == nil {
		t.Error("expected error")
	}
	// Cancelled context during LCS.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := d.Diff(cctx, "o", strings.NewReader("a\nb\n"), "n", strings.NewReader("c\nd\n")); err == nil {
		t.Error("expected ctx error")
	}
}

func TestBuiltinRisk(t *testing.T) {
	r := BuiltinRisk()
	cases := map[string]contracts.RiskAction{
		"execute factoryreset":       contracts.RiskBlock,
		"write erase":                contracts.RiskBlock,
		"request system zeroize":     contracts.RiskBlock,
		"format flash:":              contracts.RiskBlock,
		"reload":                     contracts.RiskApproval,
		"execute reboot":             contracts.RiskApproval,
		"request system reboot":      contracts.RiskApproval,
		" shutdown":                  contracts.RiskApproval,
		"purge":                      contracts.RiskApproval,
		"hostname R1":                contracts.RiskAllow,
		"set allowaccess ping https": contracts.RiskAllow,
		"no shutdown":                contracts.RiskAllow,
	}
	for cmd, want := range cases {
		d, err := r.Evaluate(context.Background(), RiskInput{Command: cmd})
		if err != nil || d.Action != want {
			t.Errorf("%q: %v %s", cmd, err, d.Action)
		}
		if want != contracts.RiskAllow && d.RuleID == "" {
			t.Errorf("%q: no rule id", cmd)
		}
	}
}

func TestBuiltinRedactor(t *testing.T) {
	r := BuiltinRedactor()
	cases := []struct{ in, want string }{
		{"        set password ENC SH2EXAMPLE=", "        set password ENC <redacted>"},
		{"set psksecret ENC abc", "set psksecret ENC <redacted>"},
		{"enable secret 5 $1$abcd$hash", "enable secret 5 <redacted>"},
		{"username admin privilege 15 secret 9 $9$xyz", "username admin privilege 15 secret 9 <redacted>"},
		{"snmp-server community s3cr3t RO", "snmp-server community <redacted> RO"},
		{"tacacs-server host 192.0.2.5 key 7 0822455D0A16", "tacacs-server host 192.0.2.5 key 7 <redacted>"},
		{`encrypted-password "$6$abc";`, `encrypted-password "<redacted>";`},
		{`secret "$9$abc"; ## SECRET-DATA`, `secret "<redacted>"; ## SECRET-DATA`},
		{" password 7 0822455D0A16", " password 7 <redacted>"},
		{" key-string 7 ABCDEF", " key-string 7 <redacted>"},
		{"hostname R1\nenable password cisco", "hostname R1\nenable password <redacted>"},
		{"hostname R1", "hostname R1"},
	}
	for _, tc := range cases {
		if got := r.Redact("x", tc.in); got != tc.want {
			t.Errorf("Redact(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestErrHelpers(t *testing.T) {
	if errCode(errors.New("x")) != contracts.ErrInternal || errCode(contracts.Errf(contracts.ErrLocked, "x")) != contracts.ErrLocked {
		t.Error("errCode")
	}
	w := wrapErr(contracts.ErrUnavailable, "ctx", errors.New("plain"))
	if w.Code != contracts.ErrUnavailable || w.Message != "ctx: plain" {
		t.Errorf("%+v", w)
	}
	w = wrapErr(contracts.ErrUnavailable, "ctx", &contracts.Error{Code: contracts.ErrTXDenied, Message: "m", Details: map[string]any{"a": 1}})
	if w.Code != contracts.ErrTXDenied || w.Details["a"] != 1 {
		t.Errorf("%+v", w)
	}
	if w := wrapErr(contracts.ErrInternal, "only", nil); w.Message != "only" {
		t.Error(w)
	}
	if truncate("abc", 5) != "abc" || truncate("abcdef", 3) != "abc…" {
		t.Error("truncate")
	}
	if lastNonEmpty("a\n b \n\n") != "b" || lastNonEmpty("") != "" {
		t.Error("lastNonEmpty")
	}
	if !containsEcho("R1(config)#hostname R1", "hostname R1") || containsEcho("", "x") || !containsEcho("x", "  ") {
		t.Error("containsEcho")
	}
	long := strings.Repeat("y", 50)
	if !containsEcho(long[:32], long) {
		t.Error("long echo uses prefix")
	}
}
