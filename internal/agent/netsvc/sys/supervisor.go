package sys

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"syscall"
	"time"
)

// RestartPolicy controls what a Supervisor does when its process exits.
type RestartPolicy int

const (
	RestartOnFailure RestartPolicy = iota // restart only after a non-nil exit error
	RestartAlways                         // restart after any exit
	RestartNever                          // run once
)

// SupervisorConfig configures a Supervisor.
type SupervisorConfig struct {
	Name   string
	Runner Runner
	// Cmd builds the command for each (re)start.
	Cmd   func() (Cmd, error)
	Clock Clock
	// Restart policy (default RestartOnFailure).
	Restart RestartPolicy
	// Backoff between restarts doubles from MinBackoff (1s) to MaxBackoff (60s)
	// and resets after the process stayed up for StableAfter (30s).
	MinBackoff  time.Duration
	MaxBackoff  time.Duration
	StableAfter time.Duration
	// MaxRestarts gives up after this many consecutive failures (0 = never).
	MaxRestarts int
	// StopTimeout is the SIGTERM grace period before SIGKILL (default 5s).
	StopTimeout time.Duration
	Log         *slog.Logger
	// OnExit, when set, is called (from the supervision goroutine) after every exit.
	OnExit func(err error)
}

// ProcState is the supervision state.
type ProcState string

const (
	ProcStarting ProcState = "starting"
	ProcRunning  ProcState = "running"
	ProcBackoff  ProcState = "backoff"
	ProcStopped  ProcState = "stopped"
	ProcExited   ProcState = "exited" // ran to completion (RestartNever / success)
	ProcFailed   ProcState = "failed" // gave up after MaxRestarts
)

// ProcStatus is a snapshot of a supervised process.
type ProcStatus struct {
	State     ProcState `json:"state"`
	Pid       int       `json:"pid,omitempty"`
	Restarts  int       `json:"restarts"`
	StartedAt time.Time `json:"started_at,omitzero"`
	LastExit  time.Time `json:"last_exit,omitzero"`
	LastError string    `json:"last_error,omitempty"`
}

// Supervisor keeps one external process running with restart backoff.
type Supervisor struct {
	cfg SupervisorConfig

	mu       sync.Mutex
	st       ProcStatus
	proc     Process
	stopping bool
	started  bool
	stopCh   chan struct{}
	done     chan struct{}
	exitCh   chan error // exit of the current process
}

// NewSupervisor applies defaults and returns an idle Supervisor.
func NewSupervisor(cfg SupervisorConfig) *Supervisor {
	if cfg.Clock == nil {
		cfg.Clock = RealClock{}
	}
	if cfg.MinBackoff <= 0 {
		cfg.MinBackoff = time.Second
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = time.Minute
	}
	if cfg.MaxBackoff < cfg.MinBackoff {
		cfg.MaxBackoff = cfg.MinBackoff
	}
	if cfg.StableAfter <= 0 {
		cfg.StableAfter = 30 * time.Second
	}
	if cfg.StopTimeout <= 0 {
		cfg.StopTimeout = 5 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Supervisor{cfg: cfg, st: ProcStatus{State: ProcStopped}, stopCh: make(chan struct{}), done: make(chan struct{})}
}

// ErrAlreadyStarted is returned by a second Start.
var ErrAlreadyStarted = errors.New("supervisor already started")

// Start launches the process. The first start is synchronous: a failure to
// exec is returned directly and nothing is supervised.
func (s *Supervisor) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return ErrAlreadyStarted
	}
	s.started = true
	s.st.State = ProcStarting
	s.mu.Unlock()
	if err := s.spawn(ctx); err != nil {
		s.mu.Lock()
		s.st.State = ProcFailed
		s.st.LastError = err.Error()
		s.mu.Unlock()
		close(s.done)
		return err
	}
	go s.loop(ctx)
	return nil
}

func (s *Supervisor) spawn(ctx context.Context) error {
	cmd, err := s.cfg.Cmd()
	if err != nil {
		return err
	}
	p, err := s.cfg.Runner.Start(ctx, cmd)
	if err != nil {
		return err
	}
	ch := make(chan error, 1)
	go func() { ch <- p.Wait() }()
	s.mu.Lock()
	s.proc = p
	s.exitCh = ch
	s.st.State = ProcRunning
	s.st.Pid = p.Pid()
	s.st.StartedAt = s.cfg.Clock.Now()
	s.mu.Unlock()
	return nil
}

func (s *Supervisor) loop(ctx context.Context) {
	defer close(s.done)
	backoff := s.cfg.MinBackoff
	failures := 0
	for {
		s.mu.Lock()
		exitCh := s.exitCh
		s.mu.Unlock()
		var err error
		select {
		case err = <-exitCh:
		case <-ctx.Done():
			s.terminate(exitCh)
			s.finish(ProcStopped, nil)
			return
		}
		now := s.cfg.Clock.Now()
		s.mu.Lock()
		s.proc = nil
		s.st.Pid = 0
		s.st.LastExit = now
		if err != nil {
			s.st.LastError = err.Error()
		}
		stopping := s.stopping
		uptime := now.Sub(s.st.StartedAt)
		s.mu.Unlock()
		if s.cfg.OnExit != nil {
			s.cfg.OnExit(err)
		}
		if stopping {
			s.finish(ProcStopped, nil)
			return
		}
		switch {
		case s.cfg.Restart == RestartNever, s.cfg.Restart == RestartOnFailure && err == nil:
			s.finish(ProcExited, nil)
			return
		}
		if uptime >= s.cfg.StableAfter {
			backoff, failures = s.cfg.MinBackoff, 0
		}
		failures++
		if s.cfg.MaxRestarts > 0 && failures > s.cfg.MaxRestarts {
			s.cfg.Log.Error("process failing repeatedly, giving up", "name", s.cfg.Name, "failures", failures-1, "err", err)
			s.finish(ProcFailed, nil)
			return
		}
		s.cfg.Log.Warn("process exited, restarting", "name", s.cfg.Name, "err", err, "backoff", backoff)
		s.mu.Lock()
		s.st.State = ProcBackoff
		s.mu.Unlock()
		select {
		case <-s.cfg.Clock.After(backoff):
		case <-s.stopCh:
			s.finish(ProcStopped, nil)
			return
		case <-ctx.Done():
			s.finish(ProcStopped, nil)
			return
		}
		backoff *= 2
		if backoff > s.cfg.MaxBackoff {
			backoff = s.cfg.MaxBackoff
		}
		s.mu.Lock()
		s.st.Restarts++
		s.mu.Unlock()
		if err := s.spawn(ctx); err != nil {
			s.mu.Lock()
			s.st.LastError = err.Error()
			s.mu.Unlock()
			s.cfg.Log.Error("restart failed", "name", s.cfg.Name, "err", err)
			// Treat as an immediate exit so backoff/MaxRestarts apply.
			ch := make(chan error, 1)
			ch <- err
			s.mu.Lock()
			s.exitCh = ch
			s.st.StartedAt = s.cfg.Clock.Now()
			s.mu.Unlock()
		}
	}
}

// terminate sends SIGTERM to the current process, then SIGKILL after
// StopTimeout, and waits for it to exit. Only the loop goroutine calls it.
func (s *Supervisor) terminate(exitCh chan error) {
	s.mu.Lock()
	p := s.proc
	s.mu.Unlock()
	if p == nil {
		return
	}
	_ = p.Signal(syscall.SIGTERM)
	select {
	case <-exitCh:
		return
	case <-s.cfg.Clock.After(s.cfg.StopTimeout):
		_ = p.Kill()
	}
	<-exitCh
}

func (s *Supervisor) finish(st ProcState, _ error) {
	s.mu.Lock()
	s.st.State = st
	s.st.Pid = 0
	s.mu.Unlock()
}

// Stop terminates the process (SIGTERM, then SIGKILL) and ends supervision.
// It is safe to call more than once and before Start.
func (s *Supervisor) Stop() {
	s.mu.Lock()
	if !s.started {
		s.started = true
		s.stopping = true
		close(s.stopCh)
		close(s.done)
		s.mu.Unlock()
		return
	}
	if s.stopping {
		s.mu.Unlock()
		<-s.done
		return
	}
	s.stopping = true
	close(s.stopCh)
	p := s.proc
	s.mu.Unlock()
	if p != nil {
		_ = p.Signal(syscall.SIGTERM)
	}
	select {
	case <-s.done:
		return
	case <-s.cfg.Clock.After(s.cfg.StopTimeout):
	}
	s.mu.Lock()
	p = s.proc
	s.mu.Unlock()
	if p != nil {
		_ = p.Kill()
	}
	<-s.done
}

// Done is closed when supervision has ended.
func (s *Supervisor) Done() <-chan struct{} { return s.done }

// Status returns a snapshot.
func (s *Supervisor) Status() ProcStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st
}

// Signal sends sig to the running process (e.g. SIGHUP to reload).
func (s *Supervisor) Signal(sig syscall.Signal) error {
	s.mu.Lock()
	p := s.proc
	s.mu.Unlock()
	if p == nil {
		return errors.New(s.cfg.Name + ": not running")
	}
	return p.Signal(sig)
}
