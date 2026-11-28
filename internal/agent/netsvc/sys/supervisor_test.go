package sys_test

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
)

func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("condition not met")
}

func newSup(r *systest.Runner, c *systest.Clock, mod func(*sys.SupervisorConfig)) *sys.Supervisor {
	cfg := sys.SupervisorConfig{
		Name:   "test",
		Runner: r,
		Clock:  c,
		Cmd:    func() (sys.Cmd, error) { return sys.Cmd{Name: "daemon", Args: []string{"-f"}}, nil },
	}
	if mod != nil {
		mod(&cfg)
	}
	return sys.NewSupervisor(cfg)
}

func TestSupervisorRestartBackoff(t *testing.T) {
	r, c := systest.NewRunner(), systest.NewClock()
	var exits atomic.Int32
	s := newSup(r, c, func(cfg *sys.SupervisorConfig) {
		cfg.MinBackoff = time.Second
		cfg.MaxBackoff = 3 * time.Second
		cfg.OnExit = func(error) { exits.Add(1) }
	})
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); !errors.Is(err, sys.ErrAlreadyStarted) {
		t.Fatalf("second start: %v", err)
	}
	if st := s.Status(); st.State != sys.ProcRunning || st.Pid == 0 {
		t.Fatalf("status %+v", st)
	}
	backoffs := []time.Duration{time.Second, 2 * time.Second, 3 * time.Second, 3 * time.Second}
	for i, b := range backoffs {
		r.LastProc().Exit(errors.New("crash"))
		if !c.WaitForWaiters(1) {
			t.Fatal("no backoff timer")
		}
		waitFor(t, func() bool { return s.Status().State == sys.ProcBackoff })
		c.Advance(b - time.Millisecond)
		if len(r.Procs()) != i+1 {
			t.Fatalf("restarted too early at step %d", i)
		}
		c.Advance(time.Millisecond)
		waitFor(t, func() bool { return len(r.Procs()) == i+2 })
	}
	waitFor(t, func() bool { return s.Status().State == sys.ProcRunning })
	if st := s.Status(); st.Restarts != 4 || st.LastError != "crash" {
		t.Fatalf("status %+v", st)
	}
	// Stable run resets backoff.
	c.Advance(time.Minute)
	r.LastProc().Exit(errors.New("crash"))
	c.WaitForWaiters(1)
	c.Advance(time.Second)
	waitFor(t, func() bool { return len(r.Procs()) == 6 })
	if err := s.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	if sig := r.LastProc().Signals(); len(sig) != 1 || sig[0] != syscall.SIGHUP {
		t.Fatalf("signals %v", sig)
	}
	s.Stop()
	s.Stop() // idempotent
	<-s.Done()
	if st := s.Status(); st.State != sys.ProcStopped {
		t.Fatalf("state %s", st.State)
	}
	if exits.Load() < 6 {
		t.Fatalf("OnExit calls %d", exits.Load())
	}
	if err := s.Signal(syscall.SIGHUP); err == nil {
		t.Fatal("signal after stop")
	}
}

func TestSupervisorPolicies(t *testing.T) {
	tests := []struct {
		name   string
		policy sys.RestartPolicy
		exit   error
		want   sys.ProcState
	}{
		{"never-success", sys.RestartNever, nil, sys.ProcExited},
		{"never-failure", sys.RestartNever, errors.New("x"), sys.ProcExited},
		{"onfailure-success", sys.RestartOnFailure, nil, sys.ProcExited},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, c := systest.NewRunner(), systest.NewClock()
			s := newSup(r, c, func(cfg *sys.SupervisorConfig) { cfg.Restart = tt.policy })
			if err := s.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			r.LastProc().Exit(tt.exit)
			<-s.Done()
			if st := s.Status(); st.State != tt.want {
				t.Fatalf("state %s", st.State)
			}
			if len(r.Procs()) != 1 {
				t.Fatal("restarted")
			}
		})
	}
	t.Run("always-restarts-on-success", func(t *testing.T) {
		r, c := systest.NewRunner(), systest.NewClock()
		s := newSup(r, c, func(cfg *sys.SupervisorConfig) { cfg.Restart = sys.RestartAlways })
		_ = s.Start(context.Background())
		r.LastProc().Exit(nil)
		c.WaitForWaiters(1)
		c.Advance(time.Second)
		waitFor(t, func() bool { return len(r.Procs()) == 2 })
		// The runner records the process before the supervisor publishes
		// it; a Stop in between finds no process to signal and then waits
		// on the fake clock forever (hung under -race load). Wait until the
		// restarted process is the supervised one.
		waitFor(t, func() bool { return s.Status().Pid == r.LastProc().Pid() })
		s.Stop()
	})
}

func TestSupervisorMaxRestarts(t *testing.T) {
	r, c := systest.NewRunner(), systest.NewClock()
	s := newSup(r, c, func(cfg *sys.SupervisorConfig) { cfg.MaxRestarts = 1; cfg.MaxBackoff = time.Millisecond })
	_ = s.Start(context.Background())
	r.LastProc().Exit(errors.New("a"))
	c.WaitForWaiters(1)
	c.Advance(time.Second)
	waitFor(t, func() bool { return len(r.Procs()) == 2 })
	r.LastProc().Exit(errors.New("b"))
	<-s.Done()
	if st := s.Status(); st.State != sys.ProcFailed {
		t.Fatalf("state %s", st.State)
	}
}

func TestSupervisorStartErrors(t *testing.T) {
	r, c := systest.NewRunner(), systest.NewClock()
	s := newSup(r, c, func(cfg *sys.SupervisorConfig) {
		cfg.Cmd = func() (sys.Cmd, error) { return sys.Cmd{}, errors.New("bad config") }
	})
	if err := s.Start(context.Background()); err == nil {
		t.Fatal("want error")
	}
	<-s.Done()
	if s.Status().State != sys.ProcFailed {
		t.Fatal("state")
	}
	s.Stop()

	r2 := systest.NewRunner()
	r2.StartHook = func(sys.Cmd, *systest.Process) error { return errors.New("exec failed") }
	s2 := newSup(r2, c, nil)
	if err := s2.Start(context.Background()); err == nil {
		t.Fatal("want exec error")
	}
}

func TestSupervisorRestartSpawnFailure(t *testing.T) {
	r, c := systest.NewRunner(), systest.NewClock()
	var fail atomic.Bool
	r.StartHook = func(sys.Cmd, *systest.Process) error {
		if fail.Load() {
			return errors.New("exec failed")
		}
		return nil
	}
	s := newSup(r, c, func(cfg *sys.SupervisorConfig) { cfg.MaxRestarts = 2 })
	_ = s.Start(context.Background())
	fail.Store(true)
	r.LastProc().Exit(errors.New("crash"))
	for i := 0; i < 2; i++ {
		c.WaitForWaiters(1)
		c.Advance(time.Hour)
	}
	<-s.Done()
	if st := s.Status(); st.State != sys.ProcFailed || st.LastError != "exec failed" {
		t.Fatalf("status %+v", st)
	}
}

func TestSupervisorStopDuringBackoff(t *testing.T) {
	r, c := systest.NewRunner(), systest.NewClock()
	s := newSup(r, c, nil)
	_ = s.Start(context.Background())
	r.LastProc().Exit(errors.New("crash"))
	waitFor(t, func() bool { return s.Status().State == sys.ProcBackoff })
	s.Stop()
	if s.Status().State != sys.ProcStopped {
		t.Fatal("state")
	}
}

func TestSupervisorStopKillsStubborn(t *testing.T) {
	r, c := systest.NewRunner(), systest.NewClock()
	r.StartHook = func(_ sys.Cmd, p *systest.Process) error { p.ExitOnSignal = false; return nil }
	s := newSup(r, c, func(cfg *sys.SupervisorConfig) { cfg.StopTimeout = time.Second })
	_ = s.Start(context.Background())
	p := r.LastProc()
	done := make(chan struct{})
	go func() { s.Stop(); close(done) }()
	c.WaitForWaiters(1)
	c.Advance(time.Second)
	// Kill is just a signal for the fake; make it exit now.
	waitFor(t, func() bool { return len(p.Signals()) == 2 })
	p.Exit(errors.New("killed"))
	<-done
	if sig := p.Signals(); sig[0] != syscall.SIGTERM {
		t.Fatalf("signals %v", sig)
	}
}

func TestSupervisorContextCancel(t *testing.T) {
	r, c := systest.NewRunner(), systest.NewClock()
	s := newSup(r, c, nil)
	ctx, cancel := context.WithCancel(context.Background())
	_ = s.Start(ctx)
	cancel()
	<-s.Done()
	if s.Status().State != sys.ProcStopped {
		t.Fatal("state")
	}
	// Cancel during backoff.
	s2 := newSup(r, c, nil)
	ctx2, cancel2 := context.WithCancel(context.Background())
	_ = s2.Start(ctx2)
	r.LastProc().Exit(errors.New("x"))
	waitFor(t, func() bool { return s2.Status().State == sys.ProcBackoff })
	cancel2()
	<-s2.Done()
	// Cancel with a process ignoring SIGTERM -> killed after timeout.
	r3 := systest.NewRunner()
	r3.StartHook = func(_ sys.Cmd, p *systest.Process) error { p.ExitOnSignal = false; return nil }
	c3 := systest.NewClock()
	s3 := newSup(r3, c3, nil)
	ctx3, cancel3 := context.WithCancel(context.Background())
	_ = s3.Start(ctx3)
	cancel3()
	c3.WaitForWaiters(1)
	c3.Advance(time.Minute)
	p := r3.LastProc()
	waitFor(t, func() bool { return len(p.Signals()) == 2 })
	p.Exit(nil)
	<-s3.Done()
}

func TestSupervisorStopBeforeStart(t *testing.T) {
	s := newSup(systest.NewRunner(), systest.NewClock(), nil)
	s.Stop()
	<-s.Done()
	if err := s.Start(context.Background()); !errors.Is(err, sys.ErrAlreadyStarted) {
		t.Fatalf("start after stop: %v", err)
	}
}

func TestSupervisorDefaults(t *testing.T) {
	s := sys.NewSupervisor(sys.SupervisorConfig{Runner: systest.NewRunner(), MinBackoff: 10 * time.Second, MaxBackoff: time.Second,
		Cmd: func() (sys.Cmd, error) { return sys.Cmd{Name: "x"}, nil }})
	if s.Status().State != sys.ProcStopped {
		t.Fatal("initial state")
	}
}
