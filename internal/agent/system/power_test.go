package system

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestMarshalHistoryMatchesEscalateFormat(t *testing.T) {
	got := string(MarshalHistory(HistoryEntry{TS: "2026-01-02T03:04:05Z", BootID: "b\n1", UptimeS: 12, Unit: "-", Level: 0,
		Action: "manual_reboot", Result: "issued", Detail: `kernel <update> & "quoted"` + "\t"}))
	want := `{"ts":"2026-01-02T03:04:05Z","boot_id":"b1","uptime_s":12,"unit":"-","level":0,"action":"manual_reboot","result":"issued","detail":"kernel <update> & \"quoted\""}` + "\n"
	if got != want {
		t.Fatalf("\n got %s\nwant %s", got, want)
	}
}

func TestValidReason(t *testing.T) {
	for r, ok := range map[string]bool{"kernel update": true, "": false, "  ": false, strings.Repeat("x", 201): false, "a\nb": false} {
		if (validReason(r) == nil) != ok {
			t.Errorf("%q", r)
		}
	}
}

func TestRebootConfirmFlow(t *testing.T) {
	e, _ := newEnv(t)
	// step 1: token
	rec := e.do("POST", "/agent/v1/system/reboot", PowerRequest{Reason: "kernel update", Delay: contracts.Duration(10 * time.Second)})
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body)
	}
	resp := decode[PowerResponse](t, rec)
	if resp.State != "confirm_required" || resp.ConfirmToken == "" || resp.Action != PowerReboot || !resp.ExpiresAt.Equal(e.clock.Now().Add(time.Minute)) {
		t.Fatalf("%+v", resp)
	}
	// wrong token, wrong action
	if rec := e.do("POST", "/agent/v1/system/reboot", PowerRequest{Reason: "x", ConfirmToken: "nope"}); rec.Code != 403 {
		t.Fatal(rec.Code)
	}
	if rec := e.do("POST", "/agent/v1/system/shutdown", PowerRequest{Reason: "x", ConfirmToken: resp.ConfirmToken}); rec.Code != 403 {
		t.Fatal("token must be bound to the action", rec.Code)
	}
	// step 2: schedule
	rec = e.do("POST", "/agent/v1/system/reboot", PowerRequest{Reason: "kernel update", Delay: contracts.Duration(10 * time.Second), ConfirmToken: resp.ConfirmToken})
	if rec.Code != 202 {
		t.Fatal(rec.Code, rec.Body)
	}
	sch := decode[PowerResponse](t, rec)
	if sch.State != "scheduled" || !sch.At.Equal(e.clock.Now().Add(10*time.Second)) {
		t.Fatalf("%+v", sch)
	}
	// token is single use; second request conflicts while pending
	if rec := e.do("POST", "/agent/v1/system/reboot", PowerRequest{Reason: "again"}); rec.Code != 409 {
		t.Fatal(rec.Code)
	}
	st := decode[PowerStatus](t, e.do("GET", "/agent/v1/system/power", nil))
	if st.Pending == nil || st.Pending.Action != PowerReboot {
		t.Fatalf("%+v", st)
	}
	if e.hasLine("systemctl reboot") {
		t.Fatal("rebooted early")
	}
	e.clock.Advance(10 * time.Second)
	e.requireLine("systemctl reboot")
	b, err := os.ReadFile(filepath.Join(e.root, "/var/lib/csd/watchdog/history.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"ts":"2026-01-02T03:04:15Z","boot_id":"boot-1","uptime_s":1234,"unit":"-","level":0,"action":"manual_reboot","result":"issued","detail":"kernel update"}` + "\n"
	if string(b) != want {
		t.Fatalf("history\n got %s\nwant %s", b, want)
	}
	if last, ok := e.fs.Get("/var/lib/csd/run/last-reboot.json"); !ok || !strings.Contains(last, `"reason":"kernel update"`) {
		t.Fatal(last)
	}
	// already in progress: cancel conflicts? timer fired -> Stop false
	if _, err := e.svc.power.Cancel(); errCode(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
}

func TestShutdownFailureAndCancel(t *testing.T) {
	e, ch := newEnv(t)
	tok, err := e.svc.power.Request(PowerShutdown, PowerRequest{Reason: "move rack"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.power.Request(PowerShutdown, PowerRequest{Reason: "move rack", ConfirmToken: tok.ConfirmToken}); err != nil {
		t.Fatal(err)
	}
	ok, err := e.svc.power.Cancel()
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	if rec := e.do("DELETE", "/agent/v1/system/power", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"canceled":false`) {
		t.Fatal(rec.Body.String())
	}
	e.clock.Advance(time.Minute)
	if e.hasLine("systemctl poweroff") {
		t.Fatal("canceled shutdown ran")
	}
	b, _ := os.ReadFile(filepath.Join(e.root, "/var/lib/csd/watchdog/history.jsonl"))
	if !strings.Contains(string(b), `"action":"manual_shutdown","result":"canceled"`) {
		t.Fatal(string(b))
	}
	// failing poweroff is recorded and does not block a new request
	ch.on("systemctl poweroff", systest.Fail(1, "denied"))
	tok, _ = e.svc.power.Request(PowerShutdown, PowerRequest{Reason: "r"})
	_, _ = e.svc.power.Request(PowerShutdown, PowerRequest{Reason: "r", ConfirmToken: tok.ConfirmToken})
	e.clock.Advance(DefaultPowerDelay)
	e.requireLine("systemctl poweroff")
	if st := e.svc.power.Status(); st.Pending == nil || st.Pending.Error == "" {
		t.Fatalf("%+v", st)
	}
	if _, err := e.svc.power.Request(PowerReboot, PowerRequest{Reason: "r"}); err != nil {
		t.Fatal("failed action must not block", err)
	}
	if ok, _ := e.svc.power.Cancel(); ok {
		t.Fatal("cancel of a failed action")
	}
}

func TestPowerGuards(t *testing.T) {
	e, _ := newEnv(t)
	p := e.svc.power
	for _, d := range []time.Duration{time.Millisecond, 2 * time.Hour} {
		if _, err := p.Request(PowerReboot, PowerRequest{Reason: "r", Delay: contracts.Duration(d)}); errCode(err) != contracts.ErrInvalid {
			t.Fatal(d, err)
		}
	}
	if _, err := p.Request(PowerReboot, PowerRequest{}); errCode(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	// expired token
	tok, _ := p.Request(PowerReboot, PowerRequest{Reason: "r"})
	e.clock.Advance(2 * time.Minute)
	if _, err := p.Request(PowerReboot, PowerRequest{Reason: "r", ConfirmToken: tok.ConfirmToken}); errCode(err) != contracts.ErrForbidden {
		t.Fatal(err)
	}
	// maintenance flag / running job → conflict unless force
	e.fs.Set("/var/lib/csd/watchdog/maintenance", "77 boot-1\n")
	e.fs.Set("/proc/77/status", "")
	release := make(chan struct{})
	j, _ := e.svc.jobs.startFunc("x", nil, func(context.Context, func(string)) (any, error) { <-release; return nil, nil })
	_, err := p.Request(PowerReboot, PowerRequest{Reason: "r"})
	ce := asCE(err)
	if ce == nil || ce.Code != contracts.ErrConflict || len(ce.Details["active"].([]string)) != 2 {
		t.Fatalf("%+v", ce)
	}
	if st := p.Status(); !st.Maintenance || len(st.Busy) != 2 {
		t.Fatalf("%+v", st)
	}
	if _, err := p.Request(PowerReboot, PowerRequest{Reason: "r", Force: true}); err != nil {
		t.Fatal(err)
	}
	close(release)
	e.waitJob(j.ID)
	if rec := e.do("POST", "/agent/v1/system/reboot", "{"); rec.Code != 400 {
		t.Fatal(rec.Code)
	}
	if rec := e.do("POST", "/agent/v1/system/reboot", PowerRequest{}); rec.Code != 400 {
		t.Fatal(rec.Code)
	}
}

func asCE(err error) *contracts.Error {
	if err == nil {
		return nil
	}
	ce, _ := err.(*contracts.Error)
	return ce
}

func TestUptime(t *testing.T) {
	e, _ := newEnv(t)
	if e.svc.uptime() != 1234 {
		t.Fatal()
	}
	e.fs.Set("/proc/uptime", "")
	if e.svc.uptime() != 0 {
		t.Fatal()
	}
	e.fs.Remove("/proc/uptime")
	if e.svc.uptime() != 0 {
		t.Fatal()
	}
}
