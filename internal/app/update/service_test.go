package update

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/bundle"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestNewValidation(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("want StateDir error")
	}
	file := filepath.Join(t.TempDir(), "f")
	os.WriteFile(file, nil, 0o644)
	if _, err := New(Config{StateDir: filepath.Join(file, "x")}); err == nil {
		t.Fatal("want mkdir error")
	}
	s, err := New(Config{StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if s.cfg.Arch == "" || s.cfg.Version() == "" || s.cfg.TrustDir != bundle.DefaultTrustDir {
		t.Fatal("defaults")
	}
	// Default trust dir loader (missing dir = empty store).
	s.cfg.TrustDir = filepath.Join(t.TempDir(), "none")
	ts, err := s.trust()
	if err != nil || len(ts.Keys()) != 0 {
		t.Fatal(err)
	}
	if _, err := freeSpace(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if _, err := freeSpace(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("want statfs error")
	}
}

func TestUploadAndPlan(t *testing.T) {
	e := newEnv(t)
	s := e.svc()
	b := coreBundle(e, "1.5.0")
	u := upload(t, s, b)
	if u.Manifest.Version != "1.5.0" || u.KeyID != e.sk.ID.String() || len(u.Plan) != 2 {
		t.Fatalf("upload = %+v", u)
	}
	if u.Plan[0].Status != "pending" || u.Plan[1].Status != "skipped" {
		t.Fatalf("plan = %+v", u.Plan)
	}
	if !e.events.has("update.staged") {
		t.Fatal("no staged event")
	}
	if got := s.Uploads(); len(got) != 1 || got[0].ID != u.ID {
		t.Fatalf("uploads = %+v", got)
	}
	if _, err := s.GetUpload("nope"); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	// Reload from disk.
	s2 := e.svc()
	if _, err := s2.GetUpload(u.ID); err != nil {
		t.Fatal(err)
	}
	// Inspect only: not kept.
	iu, err := s.Upload(context.Background(), bytes.NewReader(b), -1, "upload", false)
	if err != nil || iu.Path != "" {
		t.Fatal(err)
	}
	if len(s.Uploads()) != 1 {
		t.Fatal("inspect kept the bundle")
	}
	// Max uploads.
	upload(t, s, b)
	if _, err := s.Upload(context.Background(), bytes.NewReader(b), int64(len(b)), "upload", true); code(err) != contracts.ErrResourceLimit {
		t.Fatalf("err = %v", err)
	}
	if err := s.DeleteUpload(u.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUpload(u.ID); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := os.Stat(u.Path); !os.IsNotExist(err) {
		t.Fatal("bundle file not removed")
	}
}

func TestUploadErrors(t *testing.T) {
	e := newEnv(t)
	e.cfg.MaxUploadBytes = 1 << 20
	s := e.svc()
	b := coreBundle(e, "1.5.0")
	ctx := context.Background()
	if _, err := s.Upload(ctx, bytes.NewReader(b), 2<<20, "upload", true); code(err) != contracts.ErrResourceLimit {
		t.Fatalf("size err = %v", err)
	}
	if _, err := s.Upload(ctx, bytes.NewReader(make([]byte, 2<<20)), -1, "upload", true); code(err) != contracts.ErrResourceLimit {
		t.Fatalf("stream size err = %v", err)
	}
	if _, err := s.Upload(ctx, bytes.NewReader(b[:100]), int64(len(b)), "upload", true); code(err) != contracts.ErrInvalid {
		t.Fatalf("truncated err = %v", err)
	}
	if _, err := s.Upload(ctx, strings.NewReader("garbage"), -1, "upload", true); code(err) != contracts.ErrInvalid {
		t.Fatalf("garbage err = %v", err)
	}
	if !e.events.has("update.verify_failed") {
		t.Fatal("no verify_failed event")
	}
	// Untrusted key.
	other := newEnv(t)
	if _, err := s.Upload(ctx, bytes.NewReader(coreBundle(other, "1.5.0")), -1, "upload", true); code(err) != contracts.ErrInvalid {
		t.Fatalf("untrusted err = %v", err)
	}
	// Cancelled context.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.Upload(cctx, bytes.NewReader(b), -1, "upload", true); err == nil {
		t.Fatal("want ctx error")
	}
	// Disk space.
	e.cfg.FreeSpace = func(string) (uint64, error) { return 1 << 20, nil }
	s2 := e.svc()
	if _, err := s2.Upload(ctx, bytes.NewReader(b), int64(len(b)), "upload", true); code(err) != contracts.ErrResourceLimit {
		t.Fatalf("space err = %v", err)
	}
	e.cfg.FreeSpace = func(string) (uint64, error) { return 0, errors.New("statfs") }
	s3 := e.svc()
	if _, err := s3.Upload(ctx, bytes.NewReader(b), int64(len(b)), "upload", true); err == nil {
		t.Fatal("want statfs error")
	}
	// Trust dir error.
	e.cfg.FreeSpace = nil
	e.cfg.Trust = nil
	e.cfg.TrustDir = filepath.Join(t.TempDir(), "bad")
	os.MkdirAll(e.cfg.TrustDir, 0o755)
	os.WriteFile(filepath.Join(e.cfg.TrustDir, "x.pub"), []byte("junk"), 0o644)
	s4 := e.svc()
	if _, err := s4.Upload(ctx, bytes.NewReader(b), int64(len(b)), "upload", true); err == nil {
		t.Fatal("want trust error")
	}
}

func TestApplyCoreHappyPath(t *testing.T) {
	e := newEnv(t)
	inst := trustInstaller{e.inst}
	e.cfg.Installer = inst
	// Activation "restarts" into the new version.
	e.inst.onActive = func() { e.version.Store("1.5.0") }
	s := e.svc()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.Start(ctx)
	next, _ := bundle.GenerateKey(nil)
	b := e.bundle(bundle.Manifest{Version: "1.5.0", MinFromVersion: "1.0.0", SuccessorKeys: []string{next.Public().Blob()},
		HealthGate: &bundle.HealthGate{Timeout: "3s", StableFor: "15ms"},
		Targets:    []bundle.Target{{Kind: bundle.KindCore, Arch: testArch, Path: "payload/core.tar.gz"}}},
		files{"payload/core.tar.gz": []byte("core")})
	u := upload(t, s, b)
	if _, err := s.Apply(ctx, u.ID, ApplyOptions{}); code(err) != contracts.ErrInvalid {
		t.Fatal("confirm not required")
	}
	j, err := s.Apply(ctx, u.ID, ApplyOptions{Confirm: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Apply(ctx, u.ID, ApplyOptions{Confirm: true}); !errors.Is(err, ErrBusy) {
		t.Fatalf("busy err = %v", err)
	}
	if err := s.DeleteUpload(u.ID); code(err) != contracts.ErrConflict {
		t.Fatalf("delete in use err = %v", err)
	}
	done := waitJob(t, s, j.ID, StateSucceeded, StateFailed)
	if done.State != StateSucceeded || done.Progress != 100 || done.BackupRef == "" {
		t.Fatalf("job = %+v", done)
	}
	calls := e.inst.Calls()
	if !slices.Equal(calls, []string{"stage:1.5.0", "activate:1.5.0:3s", "commit:1.5.0"}) {
		t.Fatalf("calls = %v", calls)
	}
	if len(e.inst.trust) != 1 || len(e.inst.trust[0].AddKeys) != 1 {
		t.Fatalf("trust = %+v", e.inst.trust)
	}
	if done.Targets[0].Status != "committed" {
		t.Fatalf("targets = %+v", done.Targets)
	}
	if !e.events.has("update.committed") || !e.events.has("update.activated") {
		t.Fatal("events")
	}
	h := s.History()
	if len(h) != 1 || h[0].ID != j.ID {
		t.Fatalf("history = %+v", h)
	}
	st := s.Status(ctx)
	if st.Version != "1.5.0" || st.Busy || st.Install == nil || st.Job == nil {
		t.Fatalf("status = %+v", st)
	}
	if st.CurrentVersion != "1.0.0" || st.PreviousVersion != "0.9.0" || !st.RollbackAvailable {
		t.Fatalf("flat versions from the agent = %+v", st)
	}
	// Re-applying: core already installed -> nothing to do.
	if _, err := s.Apply(ctx, u.ID, ApplyOptions{Confirm: true}); code(err) != contracts.ErrConflict {
		t.Fatalf("reapply err = %v", err)
	}
	if _, err := s.Job("nope"); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	s.Wait()
}

func TestApplyPreconditions(t *testing.T) {
	e := newEnv(t)
	s := e.svc()
	ctx := context.Background()
	if _, err := s.Apply(ctx, "nope", ApplyOptions{Confirm: true}); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	// min_from_version.
	u := upload(t, s, e.bundle(bundle.Manifest{Version: "2.0.0", MinFromVersion: "1.2.0",
		Targets: []bundle.Target{{Kind: bundle.KindCore, Path: "payload/c"}}}, files{"payload/c": []byte("c")}))
	if _, err := s.Apply(ctx, u.ID, ApplyOptions{Confirm: true}); code(err) != contracts.ErrInvalid {
		t.Fatalf("min_from err = %v", err)
	}
	s.DeleteUpload(u.ID)
	// Downgrade.
	u = upload(t, s, e.bundle(bundle.Manifest{Version: "0.9.0", Targets: []bundle.Target{{Kind: bundle.KindCore, Path: "payload/c"}}}, files{"payload/c": []byte("c")}))
	if _, err := s.Apply(ctx, u.ID, ApplyOptions{Confirm: true}); code(err) != contracts.ErrInvalid {
		t.Fatalf("downgrade err = %v", err)
	}
	s.DeleteUpload(u.ID)
	// No target for this arch.
	u = upload(t, s, e.bundle(bundle.Manifest{Version: "1.1.0", Targets: []bundle.Target{{Kind: bundle.KindCore, Arch: "linux/amd64", Path: "payload/c"}}}, files{"payload/c": []byte("c")}))
	if _, err := s.Apply(ctx, u.ID, ApplyOptions{Confirm: true}); code(err) != contracts.ErrInvalid || !strings.Contains(err.Error(), "no core target") {
		t.Fatalf("arch err = %v", err)
	}
	s.DeleteUpload(u.ID)
	// Two core targets for the same arch.
	u = upload(t, s, e.bundle(bundle.Manifest{Version: "1.1.0", Targets: []bundle.Target{
		{Kind: bundle.KindCore, Path: "payload/c"}, {Kind: bundle.KindCore, Path: "payload/d"}}}, files{"payload/c": []byte("c"), "payload/d": []byte("d")}))
	if _, err := s.Apply(ctx, u.ID, ApplyOptions{Confirm: true}); code(err) != contracts.ErrInvalid {
		t.Fatalf("dup core err = %v", err)
	}
	s.DeleteUpload(u.ID)
	// No backup configured.
	e.cfg.Backup = nil
	s2 := e.svc()
	u = upload(t, s2, coreBundle(e, "1.5.0"))
	if _, err := s2.Apply(ctx, u.ID, ApplyOptions{Confirm: true}); code(err) != contracts.ErrUnavailable {
		t.Fatalf("backup err = %v", err)
	}
	// Disk space for apply.
	e.cfg.Backup = BackupFunc(func(context.Context, string) (string, error) { return "b", nil })
	calls := 0
	e.cfg.FreeSpace = func(string) (uint64, error) {
		calls++
		if calls > 1 {
			return 1, nil
		}
		return 1 << 40, nil
	}
	s3 := e.svc()
	for _, x := range s3.Uploads() {
		s3.DeleteUpload(x.ID)
	}
	u = upload(t, s3, coreBundle(e, "1.5.0"))
	if _, err := s3.Apply(ctx, u.ID, ApplyOptions{Confirm: true}); code(err) != contracts.ErrResourceLimit {
		t.Fatalf("space err = %v", err)
	}
}

func TestApplyNoInstallerSkipsCore(t *testing.T) {
	e := newEnv(t)
	e.cfg.Installer = nil
	s := e.svc()
	u := upload(t, s, coreBundle(e, "1.5.0"))
	if u.Plan[0].Status != "skipped" || !strings.Contains(u.Plan[0].Note, "not supported") {
		t.Fatalf("plan = %+v", u.Plan)
	}
	if _, err := s.Apply(context.Background(), u.ID, ApplyOptions{Confirm: true}); code(err) != contracts.ErrConflict {
		t.Fatalf("err = %v", err)
	}
	if st := s.Status(context.Background()); st.Install != nil {
		t.Fatal("install state without installer")
	} else if st.CurrentVersion != st.Version || st.PreviousVersion != "" || st.RollbackAvailable {
		t.Fatalf("fallback versions = %+v", st)
	}
}

func TestApplyStepFailures(t *testing.T) {
	cases := map[string]func(e *env){
		"backup": func(e *env) {
			e.cfg.Backup = BackupFunc(func(context.Context, string) (string, error) { return "", errors.New("disk full") })
		},
		"stage":    func(e *env) { e.inst.stageErr = errors.New("bad stage") },
		"activate": func(e *env) { e.inst.actErr = errors.New("bad activate") },
		"commit": func(e *env) {
			e.inst.commitErr = 3
			e.inst.onActive = func() { e.version.Store("1.5.0") }
		},
		"verify": func(e *env) {},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			setup(e)
			s := e.svc()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s.Start(ctx)
			u := upload(t, s, coreBundle(e, "1.5.0"))
			if name == "verify" {
				// Corrupt the stored bundle after upload.
				os.WriteFile(u.Path, []byte("corrupt"), 0o640)
			}
			j, err := s.Apply(ctx, u.ID, ApplyOptions{Confirm: true})
			if err != nil {
				t.Fatal(err)
			}
			done := waitJob(t, s, j.ID, StateFailed, StateSucceeded)
			if done.State != StateFailed || !strings.HasPrefix(done.Error, name) {
				t.Fatalf("job = %+v", done)
			}
			s.Wait()
			if name == "backup" {
				// The mandatory pre-update backup gates everything: nothing reached the agent.
				if calls := e.inst.Calls(); len(calls) != 0 || !strings.Contains(done.Error, "disk full") || done.Step != "backup" {
					t.Fatalf("calls=%v job=%+v", calls, done)
				}
			}
		})
	}
}

func TestGateFailureRollsBackAcrossRestart(t *testing.T) {
	e := newEnv(t)
	e.cfg.GateTimeout = 80 * time.Millisecond
	e.cfg.Health = func(context.Context) error { return errors.New("broker failing") }
	e.inst.onActive = func() { e.version.Store("1.5.0") }
	s := e.svc()
	ctx, cancel := context.WithCancel(context.Background())
	s.Start(ctx)
	u := upload(t, s, coreBundle(e, "1.5.0"))
	j, _ := s.Apply(ctx, u.ID, ApplyOptions{Confirm: true})
	got := waitJob(t, s, j.ID, StateRollingBack, StateFailed)
	if got.State != StateRollingBack || !strings.Contains(got.Message, "broker failing") {
		t.Fatalf("job = %+v", got)
	}
	cancel()
	s.Wait()
	if c := e.inst.Calls(); c[len(c)-1] != "rollback:1.0.0" {
		t.Fatalf("calls = %v", c)
	}
	// The agent rolled back and restarted the app on 1.0.0.
	e.version.Store("1.0.0")
	s2 := e.svc()
	s2.Start(context.Background())
	j2, _ := s2.Job(j.ID)
	if j2.State != StateRolledBack {
		t.Fatalf("after restart = %+v", j2)
	}
	if !s2.Status(context.Background()).Busy == false {
		t.Fatal("still busy")
	}
}

func TestGateRollbackRequestFails(t *testing.T) {
	e := newEnv(t)
	e.cfg.GateTimeout = 30 * time.Millisecond
	e.cfg.Health = func(context.Context) error { return errors.New("nope") }
	e.inst.onActive = func() { e.version.Store("1.5.0") }
	e.inst.rbErr = errors.New("agent down")
	s := e.svc()
	s.Start(context.Background())
	u := upload(t, s, coreBundle(e, "1.5.0"))
	j, _ := s.Apply(context.Background(), u.ID, ApplyOptions{Confirm: true})
	got := waitJob(t, s, j.ID, StateFailed)
	if !strings.Contains(got.Error, "agent down") {
		t.Fatalf("job = %+v", got)
	}
	s.Wait()
}

func TestGateResumesAfterRestart(t *testing.T) {
	e := newEnv(t)
	s := e.svc()
	ctx, cancel := context.WithCancel(context.Background())
	s.Start(ctx)
	// Activation "kills" the old process: cancel its context.
	e.inst.onActive = func() { cancel() }
	u := upload(t, s, coreBundle(e, "1.5.0"))
	j, _ := s.Apply(ctx, u.ID, ApplyOptions{Confirm: true})
	s.Wait()
	mid, _ := s.Job(j.ID)
	if mid.State != StateHealthGate {
		t.Fatalf("before restart = %+v", mid)
	}
	// New process on the new version resumes the gate and commits.
	e.version.Store("1.5.0")
	s2 := e.svc()
	s2.Start(context.Background())
	done := waitJob(t, s2, j.ID, StateSucceeded, StateFailed)
	if done.State != StateSucceeded {
		t.Fatalf("job = %+v", done)
	}
	s2.Wait()
}

func TestGateExpiresOnOldVersion(t *testing.T) {
	e := newEnv(t)
	e.cfg.GateTimeout = 30 * time.Millisecond
	s := e.svc()
	s.Start(context.Background())
	u := upload(t, s, coreBundle(e, "1.5.0"))
	j, _ := s.Apply(context.Background(), u.ID, ApplyOptions{Confirm: true})
	done := waitJob(t, s, j.ID, StateRolledBack, StateFailed)
	if done.State != StateRolledBack {
		t.Fatalf("job = %+v", done)
	}
	if slices.Contains(e.inst.Calls(), "rollback:1.0.0") {
		t.Fatal("old process must not request a rollback")
	}
	s.Wait()
	// Unexpected version at expiry.
	s.mu.Lock()
	dl := time.Now().Add(-time.Second)
	s.current = &Job{ID: "J1", Kind: KindApply, State: StateHealthGate, FromVersion: "1.0.0", ToVersion: "1.5.0", GateDeadline: &dl}
	s.busy = true
	s.mu.Unlock()
	e.version.Store("3.0.0")
	s.runGate(context.Background(), "J1")
	if j, _ := s.Job("J1"); j.State != StateFailed {
		t.Fatalf("job = %+v", j)
	}
	// Gate without installer.
	e.cfg.Installer = nil
	s3 := e.svc()
	s3.mu.Lock()
	s3.current = &Job{ID: "J2", Kind: KindApply, State: StateHealthGate}
	s3.mu.Unlock()
	s3.runGate(context.Background(), "J2")
	if j, _ := s3.Job("J2"); j.State != StateFailed {
		t.Fatalf("job = %+v", j)
	}
	s3.runGate(context.Background(), "unknown")
}

func TestStartRecovery(t *testing.T) {
	cases := []struct {
		job     Job
		version string
		want    string
	}{
		{Job{Kind: KindApply, State: StateRunning, Step: "backup"}, "1.0.0", StateFailed},
		{Job{Kind: KindApply, State: StateRollingBack, ToVersion: "1.5.0"}, "1.0.0", StateRolledBack},
		{Job{Kind: KindApply, State: StateRollingBack, ToVersion: "1.5.0"}, "1.5.0", StateFailed},
		{Job{Kind: KindRollback, State: StateRollingBack, FromVersion: "1.5.0"}, "1.0.0", StateSucceeded},
		{Job{Kind: KindRollback, State: StateRunning, FromVersion: "1.5.0"}, "1.5.0", StateFailed},
		{Job{Kind: KindOSUpgrade, State: StateRunning}, "1.0.0", StateFailed},
	}
	for i, c := range cases {
		e := newEnv(t)
		s := e.svc()
		c.job.ID = "J"
		s.mu.Lock()
		s.current = &c.job
		s.saveLocked()
		s.mu.Unlock()
		e.version.Store(c.version)
		s2 := e.svc()
		s2.Start(context.Background())
		j, _ := s2.Job("J")
		if j.State != c.want {
			t.Errorf("case %d: state %s, want %s (%+v)", i, j.State, c.want, j)
		}
	}
	// Done job: nothing happens. Corrupt jobs.json is ignored.
	e := newEnv(t)
	s := e.svc()
	s.Start(context.Background())
	os.WriteFile(s.jobsPath(), []byte("{"), 0o640)
	if _, err := New(e.cfg); err != nil {
		t.Fatal(err)
	}
	os.Remove(s.jobsPath())
	os.Mkdir(s.jobsPath(), 0o755)
	if _, err := New(e.cfg); err == nil {
		t.Fatal("want read error")
	}
}

func TestHistoryBounded(t *testing.T) {
	e := newEnv(t)
	e.cfg.HistoryMax = 2
	s := e.svc()
	for range 4 {
		j := &Job{Kind: KindOSUpgrade}
		if err := s.begin(j); err != nil {
			t.Fatal(err)
		}
		s.finish(j.ID, StateSucceeded, "ok", "")
	}
	if len(s.History()) != 2 {
		t.Fatalf("history = %d", len(s.History()))
	}
	// Reload trims too.
	e.cfg.HistoryMax = 1
	s2 := e.svc()
	if len(s2.History()) != 1 {
		t.Fatal("reload not trimmed")
	}
	// Stale updates are ignored.
	s2.update("nope", func(j *Job) { t.Fatal("called") })
	s2.finish("nope", StateFailed, "", "")
	s2.setTarget("nope", 0, "", "")
}

func TestRollback(t *testing.T) {
	e := newEnv(t)
	s := e.svc()
	s.Start(context.Background())
	ctx := context.Background()
	if _, err := s.Rollback(ctx, RollbackOptions{}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	j, err := s.Rollback(ctx, RollbackOptions{Confirm: true})
	if err != nil {
		t.Fatal(err)
	}
	if j.ToVersion != "0.9.0" {
		t.Fatalf("to = %s", j.ToVersion)
	}
	got := waitJob(t, s, j.ID, StateRollingBack)
	if got.Progress != 50 {
		t.Fatalf("job = %+v", got)
	}
	s.Wait()
	// Rollback failure.
	e2 := newEnv(t)
	e2.inst.rbErr = errors.New("no previous")
	e2.inst.stateErr = errors.New("agent down")
	s2 := e2.svc()
	j2, err := s2.Rollback(ctx, RollbackOptions{Confirm: true, Reason: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if got := waitJob(t, s2, j2.ID, StateFailed); !strings.Contains(got.Error, "no previous") {
		t.Fatalf("job = %+v", got)
	}
	if st := s2.Status(ctx); st.InstallError == "" {
		t.Fatal("install error not reported")
	} else if st.CurrentVersion != st.Version || st.RollbackAvailable {
		t.Fatalf("agent unreachable must fall back to the running version: %+v", st)
	}
	s2.Wait()
	// No installer.
	e3 := newEnv(t)
	e3.cfg.Installer = nil
	if _, err := e3.svc().Rollback(ctx, RollbackOptions{Confirm: true}); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	// Busy.
	e4 := newEnv(t)
	s4 := e4.svc()
	s4.begin(&Job{Kind: KindOSUpgrade})
	if _, err := s4.Rollback(ctx, RollbackOptions{Confirm: true}); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
}

func TestOSUpgrade(t *testing.T) {
	e := newEnv(t)
	os1 := &fakeOS{}
	e.cfg.OS = os1
	s := e.svc()
	ctx := context.Background()
	ps, err := s.OSUpgradable(ctx)
	if err != nil || len(ps) != 1 {
		t.Fatal(err)
	}
	if _, err := s.OSUpgrade(ctx, OSUpgradeOptions{}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if _, err := s.OSUpgrade(ctx, OSUpgradeOptions{Confirm: true, Packages: []string{"bad name;rm"}}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if _, err := s.OSUpgrade(ctx, OSUpgradeOptions{Confirm: true, Packages: make([]string, MaxOSPackages+1)}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	// Refresh needs an OSPackagesRefresher.
	if _, err := s.OSUpgradableRefresh(ctx, true); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	ro := &refreshOS{}
	e.cfg.OS = ro
	if ps, err := e.svc().OSUpgradableRefresh(ctx, true); err != nil || len(ps) != 1 || ro.refreshed != 1 {
		t.Fatal(ps, err, ro.refreshed)
	}
	e.cfg.OS = os1
	j, err := s.OSUpgrade(ctx, OSUpgradeOptions{Confirm: true, Packages: []string{"openssl"}})
	if err != nil {
		t.Fatal(err)
	}
	done := waitJob(t, s, j.ID, StateSucceeded, StateFailed)
	if done.State != StateSucceeded || !done.OSResult.RebootRequired || !strings.Contains(done.Message, "reboot") || done.BackupRef == "" {
		t.Fatalf("job = %+v", done)
	}
	s.Wait()
	// Upgrade error.
	os1.err = errors.New("apt locked")
	j, _ = s.OSUpgrade(ctx, OSUpgradeOptions{Confirm: true})
	if got := waitJob(t, s, j.ID, StateFailed); !strings.Contains(got.Error, "apt locked") {
		t.Fatalf("job = %+v", got)
	}
	s.Wait()
	// Backup failure.
	e.cfg.Backup = BackupFunc(func(context.Context, string) (string, error) { return "", errors.New("nobackup") })
	s2 := e.svc()
	j, _ = s2.OSUpgrade(ctx, OSUpgradeOptions{Confirm: true})
	if got := waitJob(t, s2, j.ID, StateFailed); !strings.HasPrefix(got.Error, "backup") {
		t.Fatalf("job = %+v", got)
	}
	s2.Wait()
	// No backup / no OS / busy.
	e.cfg.Backup = nil
	if _, err := e.svc().OSUpgrade(ctx, OSUpgradeOptions{Confirm: true}); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	e.cfg.OS = nil
	s3 := e.svc()
	if _, err := s3.OSUpgradable(ctx); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	if _, err := s3.OSUpgrade(ctx, OSUpgradeOptions{Confirm: true}); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	e.cfg.OS = os1
	e.cfg.Backup = BackupFunc(func(context.Context, string) (string, error) { return "b", nil })
	s4 := e.svc()
	s4.begin(&Job{Kind: KindApply})
	if _, err := s4.OSUpgrade(ctx, OSUpgradeOptions{Confirm: true}); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
}

func TestEventsErrorIsLogged(t *testing.T) {
	e := newEnv(t)
	e.events.err = errors.New("db down")
	s := e.svc()
	s.emit("x", "info", "m", nil)
	e.cfg.Events = nil
	e.svc().emit("x", "info", "m", nil)
}

func TestVersionPrefixesAndStuckRollback(t *testing.T) {
	e := newEnv(t)
	e.version.Store("v1.0.0")
	e.inst.onActive = func() { e.version.Store("v1.5.0+abc123") }
	s := e.svc()
	s.Start(context.Background())
	u := upload(t, s, coreBundle(e, "1.5.0"))
	j, err := s.Apply(context.Background(), u.ID, ApplyOptions{Confirm: true})
	if err != nil {
		t.Fatal(err)
	}
	if d := waitJob(t, s, j.ID, StateSucceeded, StateFailed, StateRolledBack); d.State != StateSucceeded {
		t.Fatalf("job = %+v", d)
	}
	s.Wait()
	if u2, _ := s.GetUpload(u.ID); u2.Plan[0].Status != "skipped" {
		t.Fatalf("plan = %+v", u2.Plan)
	}
	if !sameVersion("v1.5.0", "1.5.0") || sameVersion("", "") == false || sameVersion("1.5.0", "1.5.1") || sameVersion("dev", "") {
		t.Fatal("sameVersion")
	}
	// A requested rollback whose restart never comes frees the slot.
	j2, err := s.Rollback(context.Background(), RollbackOptions{Confirm: true})
	if err != nil {
		t.Fatal(err)
	}
	if d := waitJob(t, s, j2.ID, StateFailed); !strings.Contains(d.Error, "not restarted") {
		t.Fatalf("job = %+v", d)
	}
	s.Wait()
	if s.Status(context.Background()).Busy {
		t.Fatal("still busy")
	}
}
