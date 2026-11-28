package system

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// activateWithCommit runs an activation that switches current to 1.5.0 and
// requests a commit window.
func activateWithCommit(t *testing.T, e *env, ch *cmdHandler, commit time.Duration) {
	t.Helper()
	e.installLayout()
	e.stageReady("1.5.0")
	ch.on("systemctl show --no-pager -p LoadState", unitShow(showOK))
	rec := e.do("POST", "/agent/v1/system/update/activate", map[string]any{"version": "1.5.0", "health_timeout": "60s",
		"commit_timeout": commit.String(), "breaking_schema": true, "backup_ref": "/var/lib/csd/backups/pre-update-x.tar.gz"})
	if rec.Code != 202 {
		t.Fatal(rec.Code, rec.Body)
	}
	id := decode[struct {
		OperationID string `json:"operation_id"`
	}](t, rec).OperationID
	e.fs.Symlink("/usr/lib/csd/current", "1.5.0")
	e.fs.Symlink("/usr/lib/csd/previous", "1.4.0")
	got := e.waitJob(id)
	if got.State != JobSucceeded || got.Params["breaking_schema"] != "true" || got.Params["backup_ref"] == "" {
		t.Fatalf("%+v", got)
	}
}

func TestCommitInTime(t *testing.T) {
	e, ch := newEnv(t)
	activateWithCommit(t, e, ch, 5*time.Minute)
	st := decode[UpdateStatus](t, e.do("GET", "/agent/v1/system/update/state", nil))
	if st.State != "awaiting_commit" || st.Pending != "1.5.0" || st.Current != "1.5.0" || st.CommitDeadline.IsZero() {
		t.Fatalf("%+v", st)
	}
	if rec := e.do("POST", "/agent/v1/system/update/commit", CommitRequest{Version: "1.4.0"}); rec.Code != 409 {
		t.Fatal("wrong version must conflict", rec.Code)
	}
	if rec := e.do("POST", "/agent/v1/system/update/commit", CommitRequest{Version: "1.5.0"}); rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body)
	}
	e.clock.Advance(time.Hour)
	for _, l := range e.lines() {
		if strings.Contains(l, "--rollback") {
			t.Fatal("rolled back after commit")
		}
	}
	st = e.svc.UpdateState()
	if st.State != "idle" || st.LastKnownGood != "1.5.0" || st.Pending != "" {
		t.Fatalf("%+v", st)
	}
	// idempotent; persisted
	if err := e.svc.Commit(CommitRequest{Version: "1.5.0"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := e.fs.Get("/var/lib/csd/system/update-state.json"); !strings.Contains(b, `"last_known_good": "1.5.0"`) {
		t.Fatal(b)
	}
	wantCode(t, e.svc.Commit(CommitRequest{Version: "9.9"}), contracts.ErrConflict)
	wantCode(t, e.svc.Commit(CommitRequest{Version: "current"}), contracts.ErrInvalid)
	if rec := e.do("POST", "/agent/v1/system/update/commit", "{"); rec.Code != 400 {
		t.Fatal(rec.Code)
	}
}

func TestCommitTimeoutRollsBack(t *testing.T) {
	e, ch := newEnv(t)
	activateWithCommit(t, e, ch, time.Minute)
	e.clock.Advance(time.Minute)
	found := false
	for _, l := range e.lines() {
		if strings.HasSuffix(l, "-- /usr/local/sbin/csd-install --rollback") {
			found = true
		}
	}
	if !found {
		t.Fatal("no auto-rollback", e.lines())
	}
	st := e.svc.UpdateState()
	if st.Pending != "" || !strings.Contains(st.LastError, "auto-rollback started") {
		t.Fatalf("%+v", st)
	}
	if j := e.svc.jobs.busy(); j == nil || j.Kind != KindRollback || !strings.Contains(j.Params["reason"], "commit timeout") {
		t.Fatalf("%+v", j)
	}
	if st.State != "rolling_back" {
		t.Fatal(st.State)
	}
}

func TestCommitTimeoutRetriesOnConflict(t *testing.T) {
	e, ch := newEnv(t)
	activateWithCommit(t, e, ch, time.Minute)
	// the installer is still running: rollback conflicts, retried every 30s
	e.fs.Set("/var/lib/csd/watchdog/maintenance", "4242 boot-1\n")
	e.fs.Set("/proc/4242/status", "")
	e.clock.Advance(time.Minute)
	st := e.svc.UpdateState()
	if st.Pending != "1.5.0" || !strings.Contains(st.LastError, "installer is running") {
		t.Fatalf("%+v", st)
	}
	for i := 0; i < maxCommitRetries; i++ {
		e.clock.Advance(commitRetryInterval)
	}
	if st := e.svc.UpdateState(); st.Pending != "" {
		t.Fatalf("retries not bounded: %+v", st)
	}
}

func TestCommitStateSurvivesRestart(t *testing.T) {
	e, ch := newEnv(t)
	e.installLayout()
	_ = sys.SaveJSON(e.fs, "/var/lib/csd/system/update-state.json", map[string]any{
		"pending": "1.4.0", "commit_deadline": e.clock.Now().Add(10 * time.Second)}, 0o600)
	ch.on("systemctl show --no-pager -p LoadState", unitShow(showRunning))
	rep, _ := e.svc.Start(context.Background())
	if rep.PendingCommit != "1.4.0" {
		t.Fatalf("%+v", rep)
	}
	e.clock.Advance(10 * time.Second)
	if j := e.svc.jobs.busy(); j == nil || j.Kind != KindRollback {
		t.Fatal("re-armed timer did not roll back")
	}
	// an explicit rollback clears a pending commit
	e2, ch2 := newEnv(t)
	activateWithCommit(t, e2, ch2, time.Minute)
	ch2.on("systemctl show --no-pager -p LoadState", unitShow(showRunning))
	if _, err := e2.svc.Rollback(context.Background(), RollbackRequest{Reason: "operator"}); err != nil {
		t.Fatal(err)
	}
	if st := e2.svc.UpdateState(); st.Pending != "" {
		t.Fatalf("%+v", st)
	}
	// corrupt state file is ignored
	e3, _ := newEnv(t)
	e3.fs.Set("/var/lib/csd/system/update-state.json", "{")
	if e3.svc.loadUpdateState() != "" {
		t.Fatal("corrupt")
	}
}

func TestUpdateStateValues(t *testing.T) {
	e, ch := newEnv(t)
	if st := e.svc.UpdateState(); st.State != "idle" {
		t.Fatal(st.State)
	}
	e.installLayout()
	e.stageReady("1.5.0")
	if st := e.svc.UpdateState(); st.State != "staged" {
		t.Fatal(st.State)
	}
	ch.on("systemctl show --no-pager -p LoadState", unitShow(showRunning))
	j, err := e.svc.Activate(context.Background(), ActivateRequest{Version: "1.5.0"})
	if err != nil {
		t.Fatal(err)
	}
	if st := e.svc.UpdateState(); st.State != "activating" || st.Job != j.ID {
		t.Fatalf("%+v", st)
	}
	_, err = e.svc.Activate(context.Background(), ActivateRequest{Version: "1.5.0", CommitTimeout: contracts.Duration(2 * time.Hour)})
	wantCode(t, err, contracts.ErrInvalid)
	_, err = e.svc.Activate(context.Background(), ActivateRequest{Version: "1.5.0", BackupRef: strings.Repeat("x", 600)})
	wantCode(t, err, contracts.ErrInvalid)
	_, err = e.svc.Rollback(context.Background(), RollbackRequest{Reason: strings.Repeat("x", 300)})
	wantCode(t, err, contracts.ErrInvalid)
	if commitTimeoutParam(&Job{Params: map[string]string{"commit_timeout": "x"}}) != 0 {
		t.Fatal("param")
	}
	_ = systest.Output
}

func TestRollbackStartFailure(t *testing.T) {
	e, ch := newEnv(t)
	e.installLayout()
	ch.on("systemd-run", systest.Fail(1, "dbus"))
	_, err := e.svc.Rollback(context.Background(), RollbackRequest{})
	wantCode(t, err, contracts.ErrUnavailable)
}

func TestPackagesUpdatesAlias(t *testing.T) {
	e, ch := newEnv(t)
	ch.on("systemd-run --pipe --wait --collect --quiet --no-ask-password --unit=csd-apt-list", systest.Output(aptListOut))
	rec := e.do("GET", "/agent/v1/system/packages/updates", nil)
	items := decode[[]UpgradablePackage](t, rec)
	if len(items) != 3 {
		t.Fatal(items)
	}
	if rec := e.do("GET", "/agent/v1/system/update/versions", nil); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
}
