package configmgmt

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type nopTerm struct{}

func (nopTerm) Input([]byte) []byte { return nil }

var rest = contracts.Principal{Name: "tester", Source: contracts.SourceREST, ClientID: "cli-1"}

func commandsOf(ch *Change) []string {
	var out []string
	for _, c := range ch.Preview.Commands {
		out = append(out, c.Command)
	}
	return out
}

func TestPreviewFortiGatePaste(t *testing.T) {
	h := newHarness(t)
	ctx := ctxT(t)
	if _, err := h.svc.Capture(ctx, CaptureRequest{DeviceID: "fgt1", SessionID: "fgt-ser", Vendor: "fortinet"}); err != nil {
		t.Fatal(err)
	}
	cand := "#config-version=FGT60F\nconfig system interface\n    edit \"wan1\"\n        set allowaccess ping https\n    next\nend\nconfig system admin\n    edit \"ops\"\n        set password ENC secretvalue\n    next\nend\n"
	ch, err := h.svc.Preview(ctx, PreviewRequest{DeviceID: "fgt1", SessionID: "fgt-ser", Vendor: "fortinet", Content: cand, Principal: rest})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"config system interface", "    edit \"wan1\"", "        set allowaccess ping https", "    next", "end",
		"config system admin", "    edit \"ops\"", "        set password ENC <redacted>", "    next", "end",
	}
	if got := commandsOf(ch); !reflect.DeepEqual(got, want) {
		t.Errorf("commands:\n%q\nwant\n%q", got, want)
	}
	pv := ch.Preview
	if pv.Strategy != StrategyPaste || pv.CandidateLines != 10 || pv.CommandsTotal != 10 || pv.Method != "serial" {
		t.Errorf("preview %+v", pv)
	}
	if pv.BaseConfigID == "" || pv.Diff.Unified == "" || strings.Contains(pv.Diff.Unified, "secretvalue") {
		t.Errorf("diff must exist and be redacted: %q", pv.Diff.Unified)
	}
	if pv.AlreadyPresent == 0 {
		t.Error("expected already-present lines (\"next\", \"end\" ...)")
	}
	if pv.Risk.Highest != contracts.RiskAllow || pv.EstimatedDuration <= 0 || !strings.Contains(pv.Target, "fgt1") {
		t.Errorf("risk/estimate/target %+v %v %s", pv.Risk, pv.EstimatedDuration, pv.Target)
	}
	if !strings.Contains(pv.Operation, "paste 10 configuration lines") || !strings.Contains(pv.Operation, "pre-change backup") {
		t.Errorf("operation %q", pv.Operation)
	}
	if len(pv.Warnings) < 2 || len(pv.Verification) != 1 || pv.Verification[0].Type != CheckPrompt {
		t.Errorf("warnings/verification %v %v", pv.Warnings, pv.Verification)
	}
	if pv.Pacing.LineDelay <= 0 {
		t.Error("serial default pacing")
	}
	stored, err := h.svc.GetChange(ctx, ch.ID)
	if err != nil || stored.State != StatePreviewed || stored.Preview.CandidateSHA256 == "" {
		t.Errorf("stored %v %+v", err, stored)
	}
	cm, _ := h.configs.Get(ctx, pv.CandidateID)
	if cm.Reason != ReasonCandidate || cm.ChangeID != ch.ID {
		t.Errorf("candidate meta %+v", cm)
	}
}

func TestPreviewCiscoMerge(t *testing.T) {
	h := newHarness(t)
	ctx := ctxT(t)
	cand := "Building configuration...\n!\nntp server 192.0.2.123\ninterface GigabitEthernet0/1\n no shutdown\n!\nend\n"
	ch, err := h.svc.Preview(ctx, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ssh", Vendor: "cisco", Content: cand, Save: true, Principal: rest})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"configure terminal", "ntp server 192.0.2.123", "interface GigabitEthernet0/1", " no shutdown", "end", "write memory"}
	if got := commandsOf(ch); !reflect.DeepEqual(got, want) {
		t.Errorf("commands %q want %q", got, want)
	}
	phases := []string{"pre", "body", "body", "body", "post", "confirm"}
	for i, c := range ch.Preview.Commands {
		if c.Phase != phases[i] || c.Index != i {
			t.Errorf("cmd %d phase %s", i, c.Phase)
		}
	}
	if ch.Preview.BaseConfigID != "" || !strings.Contains(strings.Join(ch.Preview.Warnings, ";"), "no previous capture") {
		t.Errorf("no-base warning missing: %v", ch.Preview.Warnings)
	}
	if !strings.Contains(ch.Preview.Operation, "merge 3 lines") {
		t.Errorf("op %q", ch.Preview.Operation)
	}
}

func TestPreviewJunosCommit(t *testing.T) {
	h := newHarness(t)
	h.b.add("jx-ssh", contracts.KindSSH, nopTerm{})
	ctx := ctxT(t)
	cand := "## Last commit: 2026-11-01\nsystem {\n    host-name sw1;\n}\n"
	for _, tc := range []struct {
		strategy Strategy
		minutes  int
		want     []string
		op       string
	}{
		{"", 0, []string{"configure private", "load merge terminal", "system {", "    host-name sw1;", "}", `"\x04"`, "show | compare", "commit confirmed 5", "commit", "exit"}, "commit confirmed 5"},
		{StrategyCommit, 3, []string{"configure private", "load merge terminal", "system {", "    host-name sw1;", "}", `"\x04"`, "show | compare", "commit confirmed 3", "commit", "exit"}, "commit confirmed 3"},
		{StrategyReplace, 10, []string{"configure private", "load override terminal", "system {", "    host-name sw1;", "}", `"\x04"`, "show | compare", "commit confirmed 10", "commit", "exit"}, "replace the whole configuration"},
	} {
		ch, err := h.svc.Preview(ctx, PreviewRequest{DeviceID: "sw1", SessionID: "jx-ssh", Vendor: "juniper", Content: cand, Strategy: tc.strategy, ConfirmMinutes: tc.minutes, Principal: rest})
		if err != nil {
			t.Fatal(err)
		}
		if got := commandsOf(ch); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: commands\n%q\nwant\n%q", tc.strategy, got, tc.want)
		}
		if !strings.Contains(ch.Preview.Operation, tc.op) {
			t.Errorf("op %q", ch.Preview.Operation)
		}
		if ch.Preview.Pacing.LineDelay != 0 {
			t.Error("ssh sessions default to no line delay")
		}
	}
}

func TestPreviewRiskAndRedaction(t *testing.T) {
	h := newHarness(t)
	ch, err := h.svc.Preview(ctxT(t), PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: "hostname R1\nenable secret 5 topsecret\nreload\nwrite erase\n"})
	if err != nil {
		t.Fatal(err)
	}
	r := ch.Preview.Risk
	if r.Highest != contracts.RiskBlock || r.Blocked != 1 || r.Approval != 1 || len(r.Flagged) != 2 || len(r.Rules) != 2 {
		t.Errorf("risk %+v", r)
	}
	for _, c := range ch.Preview.Commands {
		if strings.Contains(c.Command, "topsecret") {
			t.Error("secret not redacted in preview")
		}
	}
}

type errRisk struct{}

func (errRisk) Evaluate(context.Context, RiskInput) (RiskDecision, error) {
	return RiskDecision{}, errors.New("risk down")
}

func TestPreviewErrors(t *testing.T) {
	h := newHarness(t)
	ctx := ctxT(t)
	base := PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco"}
	with := func(f func(*PreviewRequest)) PreviewRequest { r := base; f(&r); return r }
	cases := []struct {
		name string
		req  PreviewRequest
		code contracts.ErrorCode
	}{
		{"neither", base, contracts.ErrInvalid},
		{"both", with(func(r *PreviewRequest) { r.Content, r.ConfigID = "x", "y" }), contracts.ErrInvalid},
		{"too large", with(func(r *PreviewRequest) { r.Content = strings.Repeat("x", 5<<20) }), contracts.ErrResourceLimit},
		{"unsupported strategy", with(func(r *PreviewRequest) { r.Content, r.Strategy = "hostname x\n", StrategyCommit }), contracts.ErrInvalid},
		{"unknown strategy", with(func(r *PreviewRequest) { r.Content, r.Strategy = "hostname x\n", "yolo" }), contracts.ErrInvalid},
		{"empty candidate", with(func(r *PreviewRequest) { r.Content = "!\n!\n" }), contracts.ErrInvalid},
		{"bad check", with(func(r *PreviewRequest) { r.Content, r.Verification = "hostname x\n", []Check{{Type: "dns"}} }), contracts.ErrInvalid},
		{"missing config", with(func(r *PreviewRequest) { r.ConfigID = "r1~nope" }), contracts.ErrNotFound},
		{"bad device", with(func(r *PreviewRequest) { r.DeviceID, r.Content = "", "x" }), contracts.ErrInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := h.svc.Preview(ctx, tc.req); errCode(err) != tc.code {
				t.Errorf("err = %v, want %s", err, tc.code)
			}
		})
	}
	t.Run("risk evaluator error", func(t *testing.T) {
		h := newHarness(t, func(h *harness) { h.deps.Risk = errRisk{} })
		if _, err := h.svc.Preview(ctx, with(func(r *PreviewRequest) { r.Content = "hostname x\n" })); errCode(err) != contracts.ErrUnavailable {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("candidate by config id, too large", func(t *testing.T) {
		h := newHarness(t, func(h *harness) { h.cfg.MaxCandidateBytes = 10 })
		m, _ := h.configs.Put(ctx, ConfigMeta{DeviceID: "r1", Reason: ReasonManual}, strings.NewReader(strings.Repeat("hostname x\n", 5)))
		if _, err := h.svc.Preview(ctx, with(func(r *PreviewRequest) { r.ConfigID = m.ID })); errCode(err) != contracts.ErrResourceLimit {
			t.Errorf("err = %v", err)
		}
	})
}

func TestPreviewByConfigIDAndEstimate(t *testing.T) {
	h := newHarness(t)
	ctx := ctxT(t)
	m, _ := h.configs.Put(ctx, ConfigMeta{DeviceID: "r1", Reason: ReasonManual}, strings.NewReader("hostname R9\n"))
	slow := &Pacing{LineDelay: contracts.Duration(500 * time.Millisecond), ChunkSize: 1, CharDelay: contracts.Duration(10 * time.Millisecond)}
	ch, err := h.svc.Preview(ctx, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", ConfigID: m.ID, Pacing: slow,
		Verification: []Check{{Type: CheckPing, Target: "192.0.2.1", Delay: contracts.Duration(30 * time.Second)}}})
	if err != nil {
		t.Fatal(err)
	}
	if ch.Preview.CandidateID != m.ID || time.Duration(ch.Preview.EstimatedDuration) < 30*time.Second {
		t.Errorf("preview %+v", ch.Preview)
	}
}

// ---- deploy ---------------------------------------------------------------

func (h *harness) preview(t *testing.T, req PreviewRequest) *Change {
	t.Helper()
	if req.Principal.Name == "" {
		req.Principal = rest
	}
	ch, err := h.svc.Preview(ctxT(t), req)
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

func (h *harness) deploy(t *testing.T, req DeployRequest) (Job, *Change) {
	t.Helper()
	if req.Principal.Name == "" {
		req.Principal = rest
	}
	j, err := h.svc.StartDeploy(ctxT(t), req)
	if err != nil {
		t.Fatal(err)
	}
	j, err = h.svc.WaitJob(ctxT(t), j.ID)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := h.svc.GetChange(ctxT(t), req.ChangeID)
	if err != nil {
		t.Fatal(err)
	}
	return j, ch
}

func states(ch *Change) []ChangeState {
	var out []ChangeState
	for _, e := range ch.Events {
		if len(out) == 0 || out[len(out)-1] != e.State {
			out = append(out, e.State)
		}
	}
	return out
}

func TestDeployCiscoSuccess(t *testing.T) {
	h := newHarness(t)
	ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Save: true,
		Content: "ntp server 192.0.2.123\ninterface GigabitEthernet0/1\n no shutdown\n",
		Verification: []Check{
			{Type: CheckPrompt},
			{Type: CheckExpect, Command: "show running-config | include ntp server", Expect: `ntp server 192\.0\.2\.123`},
			{Type: CheckPing, Target: "192.0.2.1"},
		}})
	j, ch := h.deploy(t, DeployRequest{ChangeID: ch.ID})
	if j.State != JobSucceeded || ch.State != StateSucceeded {
		t.Fatalf("job %+v change %s: %s", j.Error, ch.State, ch.Error)
	}
	want := []ChangeState{StatePreviewed, StateBackingUp, StateDeploying, StateVerifying, StateSucceeded}
	if got := states(ch); !reflect.DeepEqual(got, want) {
		t.Errorf("states %v", got)
	}
	b, err := h.configs.Get(context.Background(), ch.Backup.ConfigID)
	if err != nil || b.Reason != ReasonPreChange || b.ChangeID != ch.ID || ch.Backup.SHA256 != b.SHA256 || !ch.Backup.Checkpoint {
		t.Errorf("backup %+v %+v %v", ch.Backup, b, err)
	}
	if ch.Deploy.LinesSent != 3 || ch.Deploy.LinesTotal != 3 || !ch.Deploy.Committed || ch.Deploy.Method != "serial" {
		t.Errorf("deploy %+v", ch.Deploy)
	}
	if !ch.Verify.OK || len(ch.Verify.Checks) != 3 {
		t.Errorf("verify %+v", ch.Verify)
	}
	sent := h.b.sentText("cisco-ser")
	order := []string{"show running-config\r", "copy running-config flash:csd-rollback.cfg\r", "configure terminal\r", "ntp server 192.0.2.123\r", "end\r", "show running-config | include ntp server\r", "write memory\r"}
	pos := 0
	for _, o := range order {
		i := strings.Index(sent[pos:], o)
		if i < 0 {
			t.Fatalf("missing or out of order: %q", o)
		}
		pos += i
	}
	run := strings.Join(h.cisco.snapshot(), "\n")
	if !strings.Contains(run, "ntp server 192.0.2.123") {
		t.Error("config not applied")
	}
	// Exclusive TX for the deploy client, then restored.
	calls := h.b.modeCalls
	if len(calls) != 2 || calls[0] != "cisco-ser:exclusive:configmgmt:"+ch.ID || calls[1] != "cisco-ser:shared:" {
		t.Errorf("tx mode calls %v", calls)
	}
	for _, r := range h.b.sent("cisco-ser") {
		if strings.Contains(r.data, "ntp server") && r.client != "configmgmt:"+ch.ID {
			t.Errorf("sent by %q", r.client)
		}
	}
	if _, err := h.svc.StartDeploy(ctxT(t), DeployRequest{ChangeID: ch.ID}); errCode(err) != contracts.ErrConflict {
		t.Errorf("redeploy of finished change: %v", err)
	}
}

func TestDeployMandatoryBackup(t *testing.T) {
	cand := "ntp server 192.0.2.123\n"
	t.Run("capture failure aborts", func(t *testing.T) {
		h := newHarness(t)
		h.cisco.showFails = true
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: cand})
		j, ch := h.deploy(t, DeployRequest{ChangeID: ch.ID})
		if j.State != JobFailed || ch.State != StateFailed || !strings.Contains(ch.Error, "mandatory pre-change backup failed") {
			t.Fatalf("state %s err %q", ch.State, ch.Error)
		}
		if ch.Backup.CaptureError == "" || ch.Backup.ConfigID != "" || ch.Backup.Skipped {
			t.Errorf("backup %+v", ch.Backup)
		}
		sent := h.b.sentText("cisco-ser")
		if strings.Contains(sent, "configure terminal") || strings.Contains(sent, "ntp server") {
			t.Error("config lines sent without backup")
		}
		if h.b.session("cisco-ser").TXMode != contracts.TXShared {
			t.Error("tx mode not restored")
		}
		if got := states(ch); !reflect.DeepEqual(got, []ChangeState{StatePreviewed, StateBackingUp, StateFailed}) {
			t.Errorf("states %v", got)
		}
	})
	t.Run("acknowledge without reason is invalid", func(t *testing.T) {
		h := newHarness(t)
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: cand})
		if _, err := h.svc.StartDeploy(ctxT(t), DeployRequest{ChangeID: ch.ID, AcknowledgeNoBackup: true}); errCode(err) != contracts.ErrInvalid {
			t.Errorf("err = %v", err)
		}
		if _, err := h.svc.StartDeploy(ctxT(t), DeployRequest{ChangeID: ch.ID, NoBackupReason: "x"}); errCode(err) != contracts.ErrInvalid {
			t.Errorf("reason without ack: %v", err)
		}
	})
	t.Run("acknowledged skip proceeds and is surfaced", func(t *testing.T) {
		h := newHarness(t)
		h.cisco.showFails = true
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: cand})
		j, ch := h.deploy(t, DeployRequest{ChangeID: ch.ID, AcknowledgeNoBackup: true, NoBackupReason: "flash full, ticket OPS-1"})
		if j.State != JobSucceeded || ch.State != StateSucceeded {
			t.Fatalf("state %s %s", ch.State, ch.Error)
		}
		if !ch.Backup.Skipped || ch.Backup.SkipReason != "flash full, ticket OPS-1" || ch.Backup.CaptureError == "" {
			t.Errorf("backup %+v", ch.Backup)
		}
		found := false
		for _, e := range ch.Events {
			found = found || e.Level == "warning" && strings.Contains(e.Message, "BACKUP SKIPPED") && strings.Contains(e.Message, "OPS-1")
		}
		if !found {
			t.Error("skip not recorded as a warning event")
		}
		ev := false
		for _, ty := range h.ev.types() {
			ev = ev || ty == "config.backup.skipped"
		}
		if !ev {
			t.Error("skip not emitted as system event")
		}
	})
}

func TestDeployPacing(t *testing.T) {
	h := newHarness(t)
	lines := []string{"ntp server 192.0.2.11", "ntp server 192.0.2.12", "ntp server 192.0.2.13", "ntp server 192.0.2.14"}
	ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: strings.Join(lines, "\n") + "\n",
		Pacing: &Pacing{LineDelay: contracts.Duration(40 * time.Millisecond), ChunkSize: 5, CharDelay: contracts.Duration(2 * time.Millisecond)}})
	_, ch = h.deploy(t, DeployRequest{ChangeID: ch.ID})
	if ch.State != StateSucceeded {
		t.Fatalf("%s %s", ch.State, ch.Error)
	}
	for _, r := range h.b.sent("cisco-ser") {
		if len(r.data) > 5 {
			t.Errorf("chunk larger than ChunkSize: %q", r.data)
		}
	}
	var cur strings.Builder
	// Body lines: consecutive line starts must be ≥ LineDelay apart.
	var bodyStarts []time.Time
	idx := 0
	var first time.Time
	for _, r := range h.b.sent("cisco-ser") {
		if cur.Len() == 0 {
			first = r.at
		}
		cur.WriteString(r.data)
		if strings.HasSuffix(r.data, "\r") || r.data == " " {
			if idx < len(lines) && strings.TrimSuffix(cur.String(), "\r") == lines[idx] {
				bodyStarts = append(bodyStarts, first)
				idx++
			}
			cur.Reset()
		}
	}
	if len(bodyStarts) != len(lines) {
		t.Fatalf("found %d body lines", len(bodyStarts))
	}
	for i := 1; i < len(bodyStarts); i++ {
		if gap := bodyStarts[i].Sub(bodyStarts[i-1]); gap < 40*time.Millisecond {
			t.Errorf("line %d sent %v after previous (< line delay)", i, gap)
		}
	}
}

func TestDeployErrorDetectionStopsAndRollsBack(t *testing.T) {
	h := newHarness(t)
	h.forti.rejectLine = func(l string) bool { return strings.Contains(l, "bogus") }
	cand := "config system interface\n    edit \"wan1\"\n        set bogus-option 1\n        set allowaccess ping\n    next\nend\n"
	ch := h.preview(t, PreviewRequest{DeviceID: "fgt1", SessionID: "fgt-ssh", Vendor: "fortinet", Content: cand})
	j, ch := h.deploy(t, DeployRequest{ChangeID: ch.ID})
	if j.State != JobFailed {
		t.Fatal("job should fail")
	}
	if ch.Deploy.LinesSent != 2 || !strings.Contains(ch.Deploy.ErrorLine, "parse error") || !strings.Contains(ch.Deploy.FailedAt, "bogus") {
		t.Errorf("deploy %+v", ch.Deploy)
	}
	if strings.Contains(h.b.sentText("fgt-ssh"), "set allowaccess ping\r") {
		t.Error("lines after the error were sent")
	}
	// FortiGate has no native rollback: generic paste of the backup, via serial.
	if ch.State != StateRolledBack || ch.Rollback.Path != "generic" || ch.Rollback.SessionID != "fgt-ser" || ch.Rollback.ConfigID != ch.Backup.ConfigID {
		t.Fatalf("rollback %s %+v", ch.State, ch.Rollback)
	}
	if !strings.Contains(h.b.sentText("fgt-ser"), "    set hostname \"FGT-LAB-A\"\r") {
		t.Error("backup not re-pasted on serial")
	}
	for _, c := range ch.Rollback.Commands {
		if strings.Contains(c, "SH2EXAMPLE") {
			t.Error("rollback commands not redacted")
		}
	}
	want := []ChangeState{StatePreviewed, StateBackingUp, StateDeploying, StateFailed, StateRollingBack, StateRolledBack}
	if got := states(ch); !reflect.DeepEqual(got, want) {
		t.Errorf("states %v", got)
	}
	if h.b.session("fgt-ser").TXMode != contracts.TXShared || h.b.session("fgt-ssh").TXMode != contracts.TXShared {
		t.Error("tx modes not restored")
	}
}

func TestVerificationFailureRollsBackViaSerial(t *testing.T) {
	h := newHarness(t)
	before := h.cisco.snapshot()
	ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ssh", Vendor: "cisco",
		Content:      "ip route 0.0.0.0 0.0.0.0 198.51.100.254\n",
		Verification: []Check{{Type: CheckExpect, Command: "show running-config | include ntp server", Expect: `ntp server 192\.0\.2\.123`}}})
	j, ch := h.deploy(t, DeployRequest{ChangeID: ch.ID})
	if j.State != JobFailed || ch.Verify == nil || ch.Verify.OK {
		t.Fatalf("verify %+v", ch.Verify)
	}
	if ch.State != StateRolledBack || ch.Rollback.Path != "vendor" || ch.Rollback.SessionID != "cisco-ser" || ch.Rollback.Method != "serial" || !ch.Rollback.OK {
		t.Fatalf("rollback %s %+v", ch.State, ch.Rollback)
	}
	if !strings.Contains(h.b.sentText("cisco-ser"), "configure replace flash:csd-rollback.cfg force\r") {
		t.Error("vendor rollback not sent on serial")
	}
	if strings.Contains(h.b.sentText("cisco-ssh"), "configure replace") {
		t.Error("rollback must prefer serial")
	}
	if got := h.cisco.snapshot(); !reflect.DeepEqual(got, before) {
		t.Errorf("running config not restored:\n%v", got)
	}
	if ch.Rollback.Verify == nil || !ch.Rollback.Verify.OK {
		t.Error("post-rollback prompt check")
	}
	want := []ChangeState{StatePreviewed, StateBackingUp, StateDeploying, StateVerifying, StateFailed, StateRollingBack, StateRolledBack}
	if got := states(ch); !reflect.DeepEqual(got, want) {
		t.Errorf("states %v", got)
	}
	if h.b.session("cisco-ser").TXMode != contracts.TXShared {
		t.Error("serial tx mode not restored")
	}
}

func TestRollbackPaths(t *testing.T) {
	cand := "ip route 0.0.0.0 0.0.0.0 198.51.100.254\n"
	failCheck := []Check{{Type: CheckExpect, Command: "show running-config | include ntp", Expect: `nomatch`}}
	t.Run("no backup and no checkpoint → rollback_failed", func(t *testing.T) {
		h := newHarness(t)
		h.cisco.showFails = true
		h.b.sendErr = func(_, d string) error {
			if strings.HasPrefix(d, "copy running-config") {
				return contracts.Errf(contracts.ErrUnavailable, "flash gone")
			}
			return nil
		}
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: cand, Verification: failCheck})
		_, ch = h.deploy(t, DeployRequest{ChangeID: ch.ID, AcknowledgeNoBackup: true, NoBackupReason: "lab"})
		if ch.State != StateRollbackFailed || ch.Rollback.Path != "none" || ch.Backup.CheckpointErr == "" {
			t.Errorf("%s %+v %+v", ch.State, ch.Rollback, ch.Backup)
		}
	})
	t.Run("checkpoint failed → generic merge of backup", func(t *testing.T) {
		h := newHarness(t, func(h *harness) { h.deps.Sessions = nil })
		h.b.sendErr = func(_, d string) error {
			if strings.HasPrefix(d, "copy running-config") {
				return contracts.Errf(contracts.ErrUnavailable, "flash gone")
			}
			return nil
		}
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ssh", Vendor: "cisco", Content: cand, Verification: failCheck})
		_, ch = h.deploy(t, DeployRequest{ChangeID: ch.ID})
		if ch.State != StateRolledBack || ch.Rollback.Path != "generic" || ch.Rollback.SessionID != "cisco-ssh" {
			t.Errorf("%s %+v", ch.State, ch.Rollback)
		}
		if len(ch.Rollback.Commands) == 0 || ch.Rollback.Commands[0] != "configure terminal" {
			t.Errorf("commands %v", ch.Rollback.Commands)
		}
		for _, c := range ch.Rollback.Commands {
			if strings.Contains(c, "s3cr3t") {
				t.Error("not redacted")
			}
		}
	})
	t.Run("no_rollback leaves device", func(t *testing.T) {
		h := newHarness(t)
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: cand, Verification: failCheck})
		_, ch = h.deploy(t, DeployRequest{ChangeID: ch.ID, NoRollback: true})
		if ch.State != StateFailed || ch.Rollback != nil {
			t.Errorf("%s %+v", ch.State, ch.Rollback)
		}
	})
	t.Run("vendor rollback output not confirmed", func(t *testing.T) {
		h := newHarness(t)
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ssh", Vendor: "cisco", Content: cand, Verification: failCheck})
		h.b.sendErr = func(_, d string) error {
			if strings.HasPrefix(d, "configure replace") {
				h.cisco.flash = map[string][]string{} // file vanished
			}
			return nil
		}
		_, ch = h.deploy(t, DeployRequest{ChangeID: ch.ID})
		if ch.State != StateRollbackFailed || ch.Rollback.Path != "vendor" || !strings.Contains(ch.Rollback.Message, "failed") {
			t.Errorf("%s %+v", ch.State, ch.Rollback)
		}
	})
	t.Run("serial rollback session unavailable", func(t *testing.T) {
		h := newHarness(t)
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ssh", Vendor: "cisco", Content: cand, Verification: failCheck})
		h.b.sessions["cisco-ser"].term.(*ciscoTerm).l.mute = true
		h.cfg.Timeouts.Prompt = 200 * time.Millisecond
		h.svc.cfg.Timeouts.Prompt = 200 * time.Millisecond
		_, ch = h.deploy(t, DeployRequest{ChangeID: ch.ID})
		if ch.State != StateRollbackFailed || !strings.Contains(ch.Rollback.Message, "prompt") {
			t.Errorf("%s %+v", ch.State, ch.Rollback)
		}
	})
}

func TestDeployFailureBeforeApplyNoRollback(t *testing.T) {
	h := newHarness(t)
	h.cisco.rejectLine = func(l string) bool { return strings.HasPrefix(l, "bogus") }
	ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: "bogus first line\nhostname R2\n"})
	_, ch = h.deploy(t, DeployRequest{ChangeID: ch.ID})
	// Line-by-line CLIs may apply a rejected line partially: Committed is set
	// as soon as a body line is sent, so rollback runs.
	if ch.State != StateRolledBack || ch.Deploy.LinesSent != 0 {
		t.Errorf("%s %+v", ch.State, ch.Deploy)
	}
}

func TestDeployGating(t *testing.T) {
	ctx := ctxT(t)
	t.Run("risk blocked", func(t *testing.T) {
		h := newHarness(t)
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: "write erase\n"})
		_, err := h.svc.StartDeploy(ctx, DeployRequest{ChangeID: ch.ID})
		if errCode(err) != contracts.ErrRiskBlocked {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("approval flow", func(t *testing.T) {
		h := newHarness(t)
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: "interface GigabitEthernet0/1\n shutdown\n"})
		_, err := h.svc.StartDeploy(ctx, DeployRequest{ChangeID: ch.ID, Principal: rest})
		ce, _ := asContractErr(err)
		if ce == nil || ce.Code != contracts.ErrApprovalRequired || ce.Details["approval_id"] != "apr-1" {
			t.Fatalf("err = %v", err)
		}
		a, _ := h.appr.Get(ctx, "apr-1")
		if a.Action != "config.apply" || a.Context["change_id"] != ch.ID || a.DeviceID != "r1" || a.RuleID == "" {
			t.Errorf("approval %+v", a)
		}
		if _, err := h.svc.StartDeploy(ctx, DeployRequest{ChangeID: ch.ID, ApprovalID: "apr-1"}); errCode(err) != contracts.ErrApprovalRequired {
			t.Errorf("pending: %v", err)
		}
		if _, err := h.svc.StartDeploy(ctx, DeployRequest{ChangeID: ch.ID, ApprovalID: "apr-9"}); errCode(err) != contracts.ErrNotFound {
			t.Errorf("unknown approval: %v", err)
		}
		// Approval for another change.
		other := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: "reload\n"})
		_, _ = h.svc.StartDeploy(ctx, DeployRequest{ChangeID: other.ID})
		if _, err := h.svc.StartDeploy(ctx, DeployRequest{ChangeID: ch.ID, ApprovalID: "apr-2"}); errCode(err) != contracts.ErrInvalid {
			t.Errorf("foreign approval: %v", err)
		}
		h.appr.set("apr-2", contracts.ApprovalDenied)
		if _, err := h.svc.StartDeploy(ctx, DeployRequest{ChangeID: other.ID, ApprovalID: "apr-2"}); errCode(err) != contracts.ErrRiskBlocked {
			t.Errorf("denied: %v", err)
		}
		h.appr.set("apr-1", contracts.ApprovalApproved)
		_, done := h.deploy(t, DeployRequest{ChangeID: ch.ID, ApprovalID: "apr-1"})
		if done.State != StateSucceeded || done.ApprovalID != "apr-1" {
			t.Errorf("approved deploy %s %s", done.State, done.Error)
		}
	})
	t.Run("no approval queue", func(t *testing.T) {
		h := newHarness(t, func(h *harness) { h.deps.Approvals = nil })
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: "reload\n"})
		if _, err := h.svc.StartDeploy(ctx, DeployRequest{ChangeID: ch.ID}); errCode(err) != contracts.ErrApprovalRequired {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("approval request fails", func(t *testing.T) {
		h := newHarness(t)
		h.appr.rerr = errors.New("queue down")
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: "reload\n"})
		if _, err := h.svc.StartDeploy(ctx, DeployRequest{ChangeID: ch.ID}); errCode(err) != contracts.ErrUnavailable {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("candidate tampered", func(t *testing.T) {
		h := newHarness(t)
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: "hostname R2\n"})
		ch.Preview.CandidateSHA256 = "deadbeef"
		_ = h.changes.Update(ctx, ch)
		if _, err := h.svc.StartDeploy(ctx, DeployRequest{ChangeID: ch.ID}); errCode(err) != contracts.ErrConflict {
			t.Errorf("err = %v", err)
		}
		ch.Preview.CandidateID = "r1~gone"
		_ = h.changes.Update(ctx, ch)
		if _, err := h.svc.StartDeploy(ctx, DeployRequest{ChangeID: ch.ID}); errCode(err) != contracts.ErrNotFound {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("unknown change", func(t *testing.T) {
		h := newHarness(t)
		if _, err := h.svc.StartDeploy(ctx, DeployRequest{ChangeID: "chg_nope"}); errCode(err) != contracts.ErrNotFound {
			t.Errorf("err = %v", err)
		}
	})
}

func TestDeployTXModeFailures(t *testing.T) {
	t.Run("cannot get exclusive", func(t *testing.T) {
		h := newHarness(t)
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: "hostname R2\n"})
		h.b.setTXErr = contracts.Errf(contracts.ErrTXDenied, "owned by someone else")
		_, ch = h.deploy(t, DeployRequest{ChangeID: ch.ID})
		if ch.State != StateFailed || !strings.Contains(ch.Error, "exclusive") {
			t.Errorf("%s %s", ch.State, ch.Error)
		}
	})
	t.Run("restore fails is recorded", func(t *testing.T) {
		h := newHarness(t)
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: "hostname R2\n"})
		h.b.sendErr = func(_, d string) error {
			if d == "end\r" {
				h.b.setTXErr = errors.New("broker restarted")
			}
			return nil
		}
		_, ch = h.deploy(t, DeployRequest{ChangeID: ch.ID})
		if ch.State != StateSucceeded || ch.Deploy.TXModeError == "" {
			t.Errorf("%s %+v", ch.State, ch.Deploy)
		}
	})
	t.Run("attach fails", func(t *testing.T) {
		h := newHarness(t)
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: "hostname R2\n"})
		h.b.attachErr = errors.New("ws down")
		_, ch = h.deploy(t, DeployRequest{ChangeID: ch.ID})
		if ch.State != StateFailed || !strings.Contains(ch.Error, "attach") || h.b.session("cisco-ser").TXMode != contracts.TXShared {
			t.Errorf("%s %s", ch.State, ch.Error)
		}
	})
	t.Run("session vanished", func(t *testing.T) {
		h := newHarness(t)
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: "hostname R2\n"})
		delete(h.b.sessions, "cisco-ser")
		_, ch = h.deploy(t, DeployRequest{ChangeID: ch.ID})
		if ch.State != StateFailed || !strings.Contains(ch.Error, "resolve") {
			t.Errorf("%s %s", ch.State, ch.Error)
		}
	})
	t.Run("broker denies mid-deploy (risk at broker)", func(t *testing.T) {
		h := newHarness(t)
		ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Content: "hostname R2\nhostname R3\n"})
		h.b.sendErr = func(_, d string) error {
			if d == "hostname R3\r" {
				return &contracts.Error{Code: contracts.ErrApprovalRequired, Message: "queued", Details: map[string]any{"approval_id": "x"}}
			}
			return nil
		}
		_, ch = h.deploy(t, DeployRequest{ChangeID: ch.ID})
		if ch.Deploy.ErrorCode != string(contracts.ErrApprovalRequired) || ch.State != StateRolledBack {
			t.Errorf("%s %+v", ch.State, ch.Deploy)
		}
	})
}

// ---- Junos commit flow on a minimal simulator --------------------------------

type junosTerm struct {
	l         lineSim
	mode      string // op | cfg | load
	committed int
	loaded    []string
	failLoad  bool
	failCmt   bool
	rollbacks []string
}

func newJunosTerm() *junosTerm {
	t := &junosTerm{mode: "op"}
	t.l.onLine = t.line
	t.l.rawCtrlD = func() string {
		if t.mode != "load" {
			return ""
		}
		t.mode = "cfg"
		if t.failLoad {
			return "\r\nerror: syntax error\r\nload complete (1 errors)\r\n[edit]\r\nuser@sw1# "
		}
		return "\r\nload complete\r\n\r\n[edit]\r\nuser@sw1# "
	}
	return t
}

func (t *junosTerm) Input(b []byte) []byte { return t.l.input(b) }

func (t *junosTerm) p() string {
	if t.mode == "op" {
		return "user@sw1> "
	}
	return "[edit]\r\nuser@sw1# "
}

func (t *junosTerm) line(line string) string {
	ln := strings.TrimSpace(line)
	if t.mode == "load" {
		t.loaded = append(t.loaded, ln)
		return ""
	}
	switch {
	case ln == "":
		return t.p()
	case ln == "set cli screen-length 0", ln == "set cli screen-width 0":
		return "Screen length set to 0\r\n" + t.p()
	case ln == "show configuration | no-more" && t.mode == "op":
		return "## Last commit: 2026-11-01 10:00:00 UTC by admin\r\nversion 21.4R3;\r\nsystem {\r\n    host-name sw1;\r\n}\r\n\r\n" + t.p()
	case ln == "configure private" && t.mode == "op":
		t.mode = "cfg"
		return "warning: uncommitted changes will be discarded on exit\r\nEntering configuration mode\r\n\r\n" + t.p()
	case strings.HasPrefix(ln, "load ") && t.mode == "cfg":
		t.mode = "load"
		return "[Type ^D at a new line to end input]\r\n"
	case ln == "show | compare":
		return "[edit system]\r\n-  host-name sw1;\r\n+  host-name sw2;\r\n\r\n" + t.p()
	case strings.HasPrefix(ln, "commit") || ln == "commit":
		if t.failCmt {
			return "error: configuration check-out failed\r\n" + t.p()
		}
		t.committed++
		return "commit complete\r\n\r\n" + t.p()
	case strings.HasPrefix(ln, "rollback "):
		t.rollbacks = append(t.rollbacks, ln)
		return "load complete\r\n\r\n" + t.p()
	case ln == "exit" || ln == "exit configuration-mode":
		t.mode = "op"
		return "Exiting configuration mode\r\n\r\n" + t.p()
	}
	return "unknown command.\r\n" + t.p()
}

func TestDeployJunosCommitConfirmed(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mut       func(*junosTerm)
		checks    []Check
		state     ChangeState
		committed int
		rollbacks []string
	}{
		{"success", nil, nil, StateSucceeded, 2, nil},
		{"load error discards", func(j *junosTerm) { j.failLoad = true }, nil, StateFailed, 0, []string{"rollback 0"}},
		{"commit error discards", func(j *junosTerm) { j.failCmt = true }, nil, StateFailed, 0, []string{"rollback 0"}},
		{"verify fails → rollback 1", nil, []Check{{Type: CheckExpect, Command: "show | compare", Expect: "nomatch"}}, StateRolledBack, 2, []string{"rollback 0", "rollback 1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, func(h *harness) { h.deps.Sessions = nil })
			jt := newJunosTerm()
			if tc.mut != nil {
				tc.mut(jt)
			}
			h.b.add("jx-ssh", contracts.KindSSH, jt)
			ch := h.preview(t, PreviewRequest{DeviceID: "sw1", SessionID: "jx-ssh", Vendor: "juniper", Content: "system {\n    host-name sw2;\n}\n", Verification: tc.checks})
			_, ch = h.deploy(t, DeployRequest{ChangeID: ch.ID})
			if ch.State != tc.state {
				t.Fatalf("state %s, want %s (%s) rollback=%+v", ch.State, tc.state, ch.Error, ch.Rollback)
			}
			if jt.committed != tc.committed || !reflect.DeepEqual(jt.rollbacks, tc.rollbacks) {
				t.Errorf("committed %d rollbacks %v", jt.committed, jt.rollbacks)
			}
			if tc.state == StateSucceeded {
				if !strings.Contains(ch.Deploy.Compare, "host-name sw2") || !reflect.DeepEqual(jt.loaded, []string{"system {", "host-name sw2;", "}"}) {
					t.Errorf("compare %q loaded %v", ch.Deploy.Compare, jt.loaded)
				}
				if !strings.Contains(h.b.sentText("jx-ssh"), "commit confirmed 5\r") {
					t.Error("commit confirmed not sent")
				}
			}
		})
	}
}

// ---- verification checks --------------------------------------------------------

type fakeDialer struct {
	banner string
	err    error
	hang   bool
}

func (f fakeDialer) DialContext(context.Context, string, string) (io.ReadWriteCloser, error) {
	if f.err != nil {
		return nil, f.err
	}
	a, b := net.Pipe()
	go func() {
		if !f.hang {
			_, _ = b.Write([]byte(f.banner))
		}
		time.Sleep(500 * time.Millisecond)
		b.Close()
	}()
	return a, nil
}

func TestVerifyChecks(t *testing.T) {
	ctx := ctxT(t)
	short := contracts.Duration(200 * time.Millisecond)
	cases := []struct {
		name   string
		mut    func(*harness)
		check  Check
		ok     bool
		msg    string
		pings  int
		noTerm bool
	}{
		{"ping ok", nil, Check{Type: CheckPing, Target: "192.0.2.1"}, true, "ok", 1, false},
		{"ping lost", func(h *harness) { h.tools.recv = 0 }, Check{Type: CheckPing, Target: "192.0.2.1", Count: 2, Retries: 2}, false, "0/2", 3, false},
		{"ping error", func(h *harness) { h.tools.err = errors.New("no route") }, Check{Type: CheckPing, Target: "192.0.2.1"}, false, "no route", 1, false},
		{"ping no tools", func(h *harness) { h.deps.Tools = nil }, Check{Type: CheckPing, Target: "192.0.2.1"}, false, "no tool runner", 0, false},
		{"ssh ok", func(h *harness) { h.deps.Dialer = fakeDialer{banner: "SSH-2.0-OpenSSH_9.6\r\n"} }, Check{Type: CheckSSH, Target: "192.0.2.1:22"}, true, "ok", 0, false},
		{"ssh bad banner", func(h *harness) { h.deps.Dialer = fakeDialer{banner: "HTTP/1.1 400"} }, Check{Type: CheckSSH, Target: "192.0.2.1:22"}, false, "unexpected banner", 0, false},
		{"ssh refused", func(h *harness) { h.deps.Dialer = fakeDialer{err: errors.New("refused")} }, Check{Type: CheckSSH, Target: "192.0.2.1:22"}, false, "refused", 0, false},
		{"ssh silent", func(h *harness) { h.deps.Dialer = fakeDialer{hang: true} }, Check{Type: CheckSSH, Target: "192.0.2.1:22", Timeout: short}, false, "", 0, false},
		{"prompt ok", nil, Check{Type: CheckPrompt}, true, "ok", 0, false},
		{"prompt no session", nil, Check{Type: CheckPrompt}, false, "no session", 0, true},
		{"expect no session", nil, Check{Type: CheckExpect, Command: "x", Expect: "y"}, false, "no session", 0, true},
		{"expect ok", nil, Check{Type: CheckExpect, Command: "show running-config | include hostname", Expect: `hostname R1`}, true, "ok", 0, false},
		{"expect mismatch", nil, Check{Type: CheckExpect, Command: "show running-config | include hostname", Expect: `hostname R9`}, false, "does not match", 0, false},
		{"expect cli error", nil, Check{Type: CheckExpect, Command: "bogus", Expect: `x`}, false, "rejected", 0, false},
		{"delay cancelled", nil, Check{Type: CheckPrompt, Delay: contracts.Duration(time.Hour)}, false, "context", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, func(h *harness) {
				if tc.mut != nil {
					tc.mut(h)
				}
			})
			var term *terminal
			if !tc.noTerm {
				c := mustCompile(t, CiscoIOSProcedure())
				var err error
				term, err = openTerminal(ctx, h.b, "cisco-ser", rest, c, Pacing{}.withDefaults(contracts.KindSerial))
				if err != nil {
					t.Fatal(err)
				}
				defer term.Close()
			}
			cctx := ctx
			if tc.check.Delay > 0 {
				var cancel context.CancelFunc
				cctx, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
				defer cancel()
			}
			res := h.svc.verify(cctx, term, []Check{tc.check}, time.Millisecond)
			if res.OK != tc.ok || len(res.Checks) != 1 || !strings.Contains(res.Checks[0].Message, tc.msg) {
				t.Errorf("res %+v", res)
			}
			if h.tools.n != tc.pings {
				t.Errorf("pings %d, want %d", h.tools.n, tc.pings)
			}
		})
	}
}

func TestCheckValidate(t *testing.T) {
	cases := []struct {
		c  Check
		ok bool
	}{
		{Check{Type: CheckPing, Target: "192.0.2.1"}, true},
		{Check{Type: CheckPing}, false},
		{Check{Type: CheckSSH, Target: "192.0.2.1:22"}, true},
		{Check{Type: CheckSSH, Target: "192.0.2.1"}, false},
		{Check{Type: CheckPrompt}, true},
		{Check{Type: CheckExpect, Command: "x", Expect: "y"}, true},
		{Check{Type: CheckExpect, Command: "x"}, false},
		{Check{Type: CheckExpect, Command: "x", Expect: "("}, false},
		{Check{Type: "dns"}, false},
		{Check{Type: CheckPrompt, Retries: 11}, false},
		{Check{Type: CheckPrompt, Retries: -1}, false},
	}
	for _, tc := range cases {
		if err := tc.c.validate(); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc.c, err)
		}
	}
	if (Check{}).timeout() != 10*time.Second || (Check{Timeout: contracts.Duration(time.Second)}).timeout() != time.Second {
		t.Error("timeout default")
	}
}

func TestDeployErrorsAreRedacted(t *testing.T) {
	h := newHarness(t, func(h *harness) { h.deps.Sessions = nil })
	// The device echoes the secret line but never returns a prompt after it.
	ft := h.b.sessions["fgt-ssh"].term.(*fortiTerm)
	orig := ft.l.onLine
	ft.l.onLine = func(line string) string {
		if strings.Contains(line, "topsecret") {
			return ""
		}
		return orig(line)
	}
	ch := h.preview(t, PreviewRequest{DeviceID: "fgt1", SessionID: "fgt-ssh", Vendor: "fortinet",
		Content: "config system admin\n    edit \"ops\"\n        set password ENC topsecret\n    next\nend\n",
		Pacing:  &Pacing{LineTimeout: contracts.Duration(200 * time.Millisecond)}})
	j, ch := h.deploy(t, DeployRequest{ChangeID: ch.ID})
	if ch.State != StateRolledBack && ch.State != StateRollbackFailed {
		t.Fatalf("state %s", ch.State)
	}
	cj, _ := json.Marshal(ch)
	jj, _ := json.Marshal(j)
	if strings.Contains(string(cj), "topsecret") || strings.Contains(string(jj), "topsecret") {
		t.Errorf("secret leaked:\nchange=%s\njob=%s", cj, jj)
	}
	if !strings.Contains(ch.Deploy.Error, "timeout") {
		t.Errorf("deploy error %q", ch.Deploy.Error)
	}
}

func TestShutdownDuringDeployStillRollsBack(t *testing.T) {
	h := newHarness(t)
	lines := "ntp server 192.0.2.11\nntp server 192.0.2.12\nntp server 192.0.2.13\nntp server 192.0.2.14\nntp server 192.0.2.15\n"
	ch := h.preview(t, PreviewRequest{DeviceID: "r1", SessionID: "cisco-ssh", Vendor: "cisco", Content: lines,
		Pacing: &Pacing{LineDelay: contracts.Duration(30 * time.Millisecond)}})
	var once sync.Once
	h.b.sendErr = func(_, d string) error {
		if d == "ntp server 192.0.2.12\r" {
			once.Do(func() { go h.svc.Close() })
		}
		return nil
	}
	before := h.cisco.snapshot()
	_, ch = h.deploy(t, DeployRequest{ChangeID: ch.ID})
	if ch.State != StateRolledBack {
		t.Fatalf("state %s: %s / %+v", ch.State, ch.Error, ch.Rollback)
	}
	if !strings.Contains(h.b.sentText("cisco-ser"), "configure replace flash:csd-rollback.cfg force\r") {
		t.Error("rollback not sent on serial after shutdown")
	}
	if !reflect.DeepEqual(h.cisco.snapshot(), before) {
		t.Error("config not restored")
	}
	if strings.Contains(h.b.sentText("cisco-ssh"), "192.0.2.15") {
		t.Error("deploy continued after shutdown")
	}
}
