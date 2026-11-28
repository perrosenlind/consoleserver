package system

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestTail(t *testing.T) {
	if tail("abc", 10) != "abc" {
		t.Fatal()
	}
	if got := tail("line1\nline2\nline3", 8); got != "line3" {
		t.Fatal(got)
	}
	if got := tail("xxxxxxxxxx", 4); got != "xxxx" {
		t.Fatal(got)
	}
}

func TestParseKV(t *testing.T) {
	kv := parseKV([]byte("A=1\r\nB=x=y\n\nnoeq\n=v\n"))
	if kv["A"] != "1" || kv["B"] != "x=y" || len(kv) != 2 {
		t.Fatal(kv)
	}
}

func TestUnitTerminal(t *testing.T) {
	tests := []struct {
		st       unitStatus
		done, ok bool
	}{
		{unitStatus{LoadState: "not-found"}, true, false},
		{unitStatus{LoadState: "loaded", ActiveState: "active", SubState: "exited", Result: "success"}, true, true},
		{unitStatus{LoadState: "loaded", ActiveState: "active", SubState: "exited", Result: "success", ExecMainStatus: 3}, true, false},
		{unitStatus{LoadState: "loaded", ActiveState: "failed", Result: "exit-code", ExecMainStatus: 1}, true, false},
		{unitStatus{LoadState: "loaded", ActiveState: "inactive", Result: "success"}, true, true},
		{unitStatus{LoadState: "loaded", ActiveState: "active", SubState: "running"}, false, false},
		{unitStatus{LoadState: "loaded", ActiveState: "activating"}, false, false},
	}
	for i, tt := range tests {
		done, ok, _ := tt.st.terminal()
		if done != tt.done || ok != tt.ok {
			t.Errorf("%d: %v %v", i, done, ok)
		}
	}
}

func TestSystemdRunGolden(t *testing.T) {
	c := systemdRun(unitSpec{Unit: "u.service", Description: "d x", Env: []string{"A=1"}, Argv: []string{"prog", "--flag"}})
	want := "systemd-run --unit=u.service --description=d x --property=RemainAfterExit=yes --no-ask-password --quiet --setenv=A=1 -- prog --flag"
	if got := strings.Join(c.Argv(), " "); got != want {
		t.Fatal(got)
	}
}

func TestStartFuncLifecycle(t *testing.T) {
	e, _ := newEnv(t)
	m := e.svc.jobs
	release := make(chan struct{})
	j, err := m.startFunc("test", map[string]string{"k": "v"}, func(ctx context.Context, progress func(string)) (any, error) {
		progress("half")
		<-release
		return map[string]int{"n": 1}, nil
	})
	if err != nil || j.State != JobRunning {
		t.Fatal(j, err)
	}
	if _, err := m.startFunc("other", nil, nil); errCode(err) != contracts.ErrConflict {
		t.Fatal("want conflict", err)
	}
	if b := m.busy(); b == nil || b.ID != j.ID {
		t.Fatal("busy")
	}
	close(release)
	got := e.waitJob(j.ID)
	if got.State != JobSucceeded || string(got.Result) != `{"n":1}` || got.FinishedAt == nil || got.Params["k"] != "v" {
		t.Fatalf("%+v", got)
	}
	if m.busy() != nil {
		t.Fatal("still busy")
	}
	j2, _ := m.startFunc("fail", nil, func(context.Context, func(string)) (any, error) {
		return nil, errors.New("boom")
	})
	if got := e.waitJob(j2.ID); got.State != JobFailed || got.Error.Code != contracts.ErrInternal || got.Error.Message != "boom" {
		t.Fatalf("%+v", got)
	}
	j3, _ := m.startFunc("fail", nil, func(context.Context, func(string)) (any, error) {
		return nil, invalid("bad")
	})
	if got := e.waitJob(j3.ID); got.Error.Code != contracts.ErrInvalid {
		t.Fatalf("%+v", got.Error)
	}
	if l := m.list(); len(l) != 3 || l[0].ID != j3.ID {
		t.Fatal("list order")
	}
	if _, err := m.get(context.Background(), "nope"); errCode(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	// Persisted journal.
	if b, ok := e.fs.Get("/var/lib/csd/system/jobs.json"); !ok || !strings.Contains(b, j3.ID) || e.fs.Mode("/var/lib/csd/system/jobs.json") != 0o600 {
		t.Fatal("journal not saved")
	}
}

func TestStartFuncInterruptedOnClose(t *testing.T) {
	e, _ := newEnv(t)
	j, _ := e.svc.jobs.startFunc("slow", nil, func(ctx context.Context, _ func(string)) (any, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	e.svc.jobs.close()
	got, _ := e.svc.jobs.get(context.Background(), j.ID)
	if got.State != JobFailed || got.Error.Code != contracts.ErrUnavailable {
		t.Fatalf("%+v", got)
	}
}

func TestUnitJobSuccessAndFailure(t *testing.T) {
	e, ch := newEnv(t)
	ch.on("systemctl show --no-pager -p LoadState", unitShow(showRunning, showOK))
	ch.on("journalctl", systest.Output("step 1\nstep 2\n"))
	var hookOK bool
	j, err := e.svc.jobs.startUnit(context.Background(), "k", nil, unitSpec{Unit: "csd-x.service", Description: "x", Argv: []string{"true"},
		OnDone: func(_ context.Context, j *Job, ok bool) (any, error) {
			hookOK = ok
			if j.Output == "" {
				t.Error("output not captured before hook")
			}
			return map[string]bool{"ok": ok}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	// running job: GET refreshes the journal tail
	if g, _ := e.svc.jobs.get(context.Background(), j.ID); g.State == JobRunning && g.Output != "step 1\nstep 2\n" {
		t.Fatalf("live output %q", g.Output)
	}
	got := e.waitJob(j.ID)
	if got.State != JobSucceeded || !hookOK || string(got.Result) != `{"ok":true}` || got.Unit != "csd-x.service" {
		t.Fatalf("%+v", got)
	}
	e.requireLine("systemctl reset-failed csd-x.service")
	e.requireLine("systemd-run --unit=csd-x.service --description=x --property=RemainAfterExit=yes --no-ask-password --quiet -- true")
	e.requireLine("systemctl show --no-pager -p LoadState -p ActiveState -p SubState -p Result -p ExecMainStatus csd-x.service")
	e.requireLine("journalctl --no-pager -o cat -n 400 -u csd-x.service")
	e.requireLine("systemctl stop csd-x.service")

	ch.on("systemctl show --no-pager -p LoadState", unitShow(showFailed))
	j2, _ := e.svc.jobs.startUnit(context.Background(), "k", nil, unitSpec{Unit: "csd-y.service", Argv: []string{"false"}})
	got = e.waitJob(j2.ID)
	if got.State != JobFailed || !strings.Contains(got.Error.Message, "exit status 1") {
		t.Fatalf("%+v", got.Error)
	}
	// hook error overrides
	ch.on("systemctl show --no-pager -p LoadState", unitShow(showOK))
	j3, _ := e.svc.jobs.startUnit(context.Background(), "k", nil, unitSpec{Unit: "csd-z.service", Argv: []string{"true"},
		OnDone: func(context.Context, *Job, bool) (any, error) { return nil, conflict("no") }})
	if got := e.waitJob(j3.ID); got.Error == nil || got.Error.Code != contracts.ErrConflict {
		t.Fatalf("%+v", got)
	}
}

func TestUnitJobStartFailureAndDeadline(t *testing.T) {
	e, ch := newEnv(t)
	ch.on("systemd-run", systest.Fail(1, "unit exists"))
	j, err := e.svc.jobs.startUnit(context.Background(), "k", nil, unitSpec{Unit: "csd-a.service", Argv: []string{"x"}})
	if err != nil || j.State != JobFailed || j.Error.Code != contracts.ErrUnavailable {
		t.Fatalf("%+v %v", j, err)
	}
	ch.on("systemd-run", systest.Output(""))
	ch.on("systemctl show --no-pager -p LoadState", unitShow(showRunning))
	j, _ = e.svc.jobs.startUnit(context.Background(), "k", nil, unitSpec{Unit: "csd-b.service", Argv: []string{"x"}, MaxDuration: 3 * time.Second, Kill: true})
	got := e.waitJob(j.ID)
	if got.State != JobFailed || got.Error.Message != "csd-b.service: timed out" {
		t.Fatalf("%+v", got.Error)
	}
	e.requireLine("systemctl stop csd-b.service")
	j, _ = e.svc.jobs.startUnit(context.Background(), "k", nil, unitSpec{Unit: "csd-c.service", Argv: []string{"x"}, MaxDuration: 3 * time.Second})
	if got := e.waitJob(j.ID); !strings.Contains(got.Error.Message, "left running") {
		t.Fatalf("%+v", got.Error)
	}
	// show errors are retried
	ch.on("systemctl show --no-pager -p LoadState", func() systest.Handler {
		n := 0
		return func(c sys.Cmd) (sys.Result, error) {
			n++
			if n == 1 {
				return sys.Result{}, errors.New("dbus")
			}
			return sys.Result{Stdout: []byte(showOK)}, nil
		}
	}())
	j, _ = e.svc.jobs.startUnit(context.Background(), "k", nil, unitSpec{Unit: "csd-d.service", Argv: []string{"x"}})
	if got := e.waitJob(j.ID); got.State != JobSucceeded {
		t.Fatalf("%+v", got)
	}
}

func TestJobLoadResumes(t *testing.T) {
	e, ch := newEnv(t)
	now := e.clock.Now()
	old := now.Add(-2 * time.Hour)
	jobs := []*Job{
		{ID: "a1", Kind: KindActivate, State: JobRunning, Unit: "csd-update-a1.service", CreatedAt: now, Params: map[string]string{"version": "1.1.0"}},
		{ID: "b2", Kind: KindStage, State: JobRunning, CreatedAt: now},
		{ID: "c3", Kind: KindPackages, State: JobRunning, Unit: "csd-os-update.service", CreatedAt: now},
		{ID: "d4", Kind: KindStage, State: JobSucceeded, CreatedAt: old, FinishedAt: &old},
		nil,
	}
	_ = sys.SaveJSON(e.fs, "/var/lib/csd/system/jobs.json", jobs, 0o600)
	e.fs.Symlink("/usr/lib/csd/current", "1.1.0")
	ch.on("systemctl show --no-pager -p LoadState", unitShow(showOK))
	rep, err := e.svc.Start(context.Background())
	if err != nil || len(rep.ResumedJobs) != 1 || rep.ResumedJobs[0] != "a1" {
		t.Fatalf("%+v %v", rep, err)
	}
	if g, _ := e.svc.jobs.get(context.Background(), "b2"); g.State != JobFailed || g.Error.Code != contracts.ErrUnavailable {
		t.Fatalf("%+v", g)
	}
	if g, _ := e.svc.jobs.get(context.Background(), "c3"); g.State != JobFailed {
		t.Fatal("second running unit job must fail (only one runs)")
	}
	if _, err := e.svc.jobs.get(context.Background(), "d4"); err == nil {
		t.Fatal("expired job not pruned")
	}
	got := e.waitJob("a1")
	if got.State != JobSucceeded || !strings.Contains(string(got.Result), `"current":"1.1.0"`) {
		t.Fatalf("%+v %s", got, got.Result)
	}
}

func TestJobLoadCorruptAndPackagesResume(t *testing.T) {
	e, _ := newEnv(t)
	e.fs.Set("/var/lib/csd/system/jobs.json", "{")
	if ids := e.svc.jobs.load(); ids != nil {
		t.Fatal(ids)
	}
	e2, ch := newEnv(t)
	_ = sys.SaveJSON(e2.fs, "/var/lib/csd/system/jobs.json", []*Job{{ID: "p1", Kind: KindPackages, State: JobRunning, Unit: osUpdateUnit, CreatedAt: e2.clock.Now()}}, 0o600)
	ch.on("systemctl show --no-pager -p LoadState", unitShow(showOK))
	e2.fs.Set("/run/reboot-required", "")
	if ids := e2.svc.jobs.load(); len(ids) != 1 {
		t.Fatal(ids)
	}
	if got := e2.waitJob("p1"); !strings.Contains(string(got.Result), `"reboot_required":true`) {
		t.Fatalf("%s", got.Result)
	}
}

func TestPruneBounds(t *testing.T) {
	e, _ := newEnv(t)
	m := e.svc.jobs
	now := e.clock.Now()
	m.mu.Lock()
	for i := 0; i < MaxJobs+10; i++ {
		f := now
		m.jobs = append(m.jobs, &Job{ID: "j" + string(rune('a'+i%26)) + string(rune('0'+i/26)), State: JobSucceeded, FinishedAt: &f})
	}
	m.jobs = append(m.jobs, &Job{ID: "run", State: JobRunning})
	m.pruneLocked(now)
	n := len(m.jobs)
	m.mu.Unlock()
	if n != MaxJobs {
		t.Fatal(n)
	}
	// only running jobs: cannot prune further
	m.mu.Lock()
	m.jobs = nil
	for i := 0; i < MaxJobs+1; i++ {
		m.jobs = append(m.jobs, &Job{ID: "r", State: JobRunning})
	}
	m.pruneLocked(now)
	n = len(m.jobs)
	m.mu.Unlock()
	if n != MaxJobs+1 {
		t.Fatal(n)
	}
}

func TestJobsHTTP(t *testing.T) {
	e, _ := newEnv(t)
	j, _ := e.svc.jobs.startFunc("x", nil, func(context.Context, func(string)) (any, error) { return nil, nil })
	e.waitJob(j.ID)
	if rec := e.do("GET", "/agent/v1/system/jobs", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), j.ID) {
		t.Fatal(rec.Body.String())
	}
	if rec := e.do("GET", "/agent/v1/system/jobs/"+j.ID, nil); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if rec := e.do("GET", "/agent/v1/system/jobs/nope", nil); rec.Code != 404 {
		t.Fatal(rec.Code)
	}
}
