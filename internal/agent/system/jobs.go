package system

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// JobState is the state of an asynchronous operation (docs/09 §3).
type JobState string

const (
	JobRunning   JobState = "running"
	JobSucceeded JobState = "succeeded"
	JobFailed    JobState = "failed"
	JobCanceled  JobState = "canceled"
)

// Job kinds.
const (
	KindStage    = "update.stage"
	KindActivate = "update.activate"
	KindRollback = "update.rollback"
	KindPackages = "packages.upgrade"
)

// Job bounds.
const (
	MaxJobs        = 64        // retained jobs
	JobRetention   = time.Hour // finished jobs older than this are dropped
	MaxJobOutput   = 64 << 10  // bytes of output tail kept per job
	journalLines   = 400       // lines read from the journal per refresh
	savedJobOutput = 8 << 10   // output tail persisted in jobs.json
)

// Job is one asynchronous operation. Jobs backed by a transient systemd unit
// (Unit != "") survive agent restarts: the job journal is persisted and the
// unit is polled again by the next agent.
type Job struct {
	ID         string            `json:"id"`
	Kind       string            `json:"kind"`
	State      JobState          `json:"state"`
	Progress   string            `json:"progress,omitempty"`
	Result     json.RawMessage   `json:"result,omitempty"`
	Error      *contracts.Error  `json:"error,omitempty"`
	Unit       string            `json:"unit,omitempty"`
	Params     map[string]string `json:"params,omitempty"`
	Output     string            `json:"output,omitempty"` // tail, ≤ MaxJobOutput bytes
	CreatedAt  time.Time         `json:"created_at"`
	FinishedAt *time.Time        `json:"finished_at,omitempty"`
	// Deadline bounds how long a unit job is polled.
	Deadline time.Time `json:"deadline,omitzero"`
	// KillOnDeadline stops the unit when the deadline passes (apt); the
	// installer is never killed (it has its own health timeout and rollback).
	KillOnDeadline bool `json:"kill_on_deadline,omitempty"`
}

func (j *Job) clone() *Job {
	c := *j
	if j.Params != nil {
		c.Params = make(map[string]string, len(j.Params))
		for k, v := range j.Params {
			c.Params[k] = v
		}
	}
	return &c
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[len(s)-n:]
	if i := strings.IndexByte(s, '\n'); i >= 0 && i < len(s)-1 {
		s = s[i+1:]
	}
	return s
}

// unitSpec describes a transient unit job.
type unitSpec struct {
	Unit        string
	Description string
	Env         []string // KEY=VALUE
	Argv        []string
	MaxDuration time.Duration
	Kill        bool
	// OnDone runs (outside the lock) when the unit finished; it may set the
	// result or turn success into failure.
	OnDone func(ctx context.Context, j *Job, ok bool) (result any, err error)
}

// jobManager runs, polls, bounds and persists jobs. All jobs are exclusive:
// at most one runs at a time (staging, installer runs and apt never overlap).
type jobManager struct {
	s    *Service
	path string

	mu      sync.Mutex
	jobs    []*Job // oldest first
	onDone  map[string]func(ctx context.Context, j *Job, ok bool) (any, error)
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	running string // id of the running job
}

func newJobManager(s *Service, path string) *jobManager {
	ctx, cancel := context.WithCancel(context.Background())
	return &jobManager{s: s, path: path, ctx: ctx, cancel: cancel, onDone: map[string]func(context.Context, *Job, bool) (any, error){}}
}

// busy returns the running job, if any.
func (m *jobManager) busy() *Job {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running == "" {
		return nil
	}
	for _, j := range m.jobs {
		if j.ID == m.running {
			return j.clone()
		}
	}
	return nil
}

func (m *jobManager) pruneLocked(now time.Time) {
	keep := m.jobs[:0]
	for _, j := range m.jobs {
		if j.State != JobRunning && j.FinishedAt != nil && now.Sub(*j.FinishedAt) > JobRetention {
			continue
		}
		keep = append(keep, j)
	}
	m.jobs = keep
	for len(m.jobs) > MaxJobs {
		idx := -1
		for i, j := range m.jobs {
			if j.State != JobRunning {
				idx = i
				break
			}
		}
		if idx < 0 {
			return
		}
		m.jobs = append(m.jobs[:idx], m.jobs[idx+1:]...)
	}
}

// saveLocked persists the job journal (output truncated).
func (m *jobManager) saveLocked() {
	out := make([]*Job, 0, len(m.jobs))
	for _, j := range m.jobs {
		c := j.clone()
		c.Output = tail(c.Output, savedJobOutput)
		out = append(out, c)
	}
	if err := sys.SaveJSON(m.s.deps.FS, m.path, out, 0o600); err != nil {
		m.s.log.Warn("save job journal", "err", err)
	}
}

// newLocked registers a running job or reports a conflict.
func (m *jobManager) newLocked(kind string, params map[string]string) (*Job, error) {
	if m.running != "" {
		return nil, &contracts.Error{Code: contracts.ErrConflict, Message: "another system job is running",
			Details: map[string]any{"active": []string{m.running}}}
	}
	now := m.s.deps.Clock.Now()
	m.pruneLocked(now)
	j := &Job{ID: m.s.newID(8), Kind: kind, State: JobRunning, Params: params, CreatedAt: now}
	m.jobs = append(m.jobs, j)
	m.running = j.ID
	return j, nil
}

func (m *jobManager) finishLocked(j *Job, result any, err error) {
	now := m.s.deps.Clock.Now()
	j.FinishedAt = &now
	if result != nil {
		if b, merr := json.Marshal(result); merr == nil {
			j.Result = b
		}
	}
	if err != nil {
		j.State = JobFailed
		var ce *contracts.Error
		if !errors.As(err, &ce) {
			ce = contracts.Errf(contracts.ErrInternal, err.Error())
		}
		j.Error = ce
	} else {
		j.State = JobSucceeded
	}
	if m.running == j.ID {
		m.running = ""
	}
	delete(m.onDone, j.ID)
	m.saveLocked()
}

// startFunc runs fn in-process. In-process jobs are not resumed after an
// agent restart (they are marked failed).
func (m *jobManager) startFunc(kind string, params map[string]string, fn func(ctx context.Context, progress func(string)) (any, error)) (*Job, error) {
	m.mu.Lock()
	j, err := m.newLocked(kind, params)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	m.saveLocked()
	snap := j.clone()
	m.wg.Add(1)
	m.mu.Unlock()
	go func() {
		defer m.wg.Done()
		progress := func(p string) {
			m.mu.Lock()
			j.Progress = p
			m.mu.Unlock()
		}
		res, err := fn(m.ctx, progress)
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.ctx.Err() != nil && err != nil {
			err = unavailable("interrupted: agent shutting down")
		}
		m.finishLocked(j, res, err)
	}()
	return snap, nil
}

// systemdRun builds the systemd-run command line of a unit job. The unit
// keeps its state after exit (RemainAfterExit) so the exit status can be read.
func systemdRun(u unitSpec) sys.Cmd {
	args := []string{"--unit=" + u.Unit, "--description=" + u.Description, "--property=RemainAfterExit=yes", "--no-ask-password", "--quiet"}
	for _, e := range u.Env {
		args = append(args, "--setenv="+e)
	}
	args = append(args, "--")
	args = append(args, u.Argv...)
	return sys.Cmd{Name: "systemd-run", Args: args}
}

// startUnit launches a transient unit and polls it.
func (m *jobManager) startUnit(ctx context.Context, kind string, params map[string]string, u unitSpec) (*Job, error) {
	m.mu.Lock()
	j, err := m.newLocked(kind, params)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	j.Unit = u.Unit
	j.KillOnDeadline = u.Kill
	if u.MaxDuration > 0 {
		j.Deadline = j.CreatedAt.Add(u.MaxDuration)
	}
	if u.OnDone != nil {
		m.onDone[j.ID] = u.OnDone
	}
	m.mu.Unlock()

	r := m.s.deps.Runner
	// A leftover failed unit of the same name blocks systemd-run.
	_, _ = r.Run(ctx, sys.Cmd{Name: "systemctl", Args: []string{"reset-failed", u.Unit}})
	if _, err := r.Run(ctx, systemdRun(u)); err != nil {
		m.mu.Lock()
		m.finishLocked(j, nil, unavailable("systemd-run "+u.Unit+": "+err.Error()))
		snap := j.clone()
		m.mu.Unlock()
		return snap, nil
	}
	m.mu.Lock()
	j.Progress = "running " + u.Unit
	m.saveLocked()
	snap := j.clone()
	m.wg.Add(1)
	m.mu.Unlock()
	go m.poll(j)
	return snap, nil
}

// unitStatus is the parsed `systemctl show` of a job unit.
type unitStatus struct {
	LoadState, ActiveState, SubState, Result string
	ExecMainStatus                           int
}

// showUnit queries the unit state.
func (m *jobManager) showUnit(ctx context.Context, unit string) (unitStatus, error) {
	res, err := m.s.deps.Runner.Run(ctx, sys.Cmd{Name: "systemctl", Args: []string{"show", "--no-pager",
		"-p", "LoadState", "-p", "ActiveState", "-p", "SubState", "-p", "Result", "-p", "ExecMainStatus", unit}})
	if err != nil {
		return unitStatus{}, err
	}
	kv := parseKV(res.Stdout)
	st := unitStatus{LoadState: kv["LoadState"], ActiveState: kv["ActiveState"], SubState: kv["SubState"], Result: kv["Result"]}
	st.ExecMainStatus, _ = strconv.Atoi(kv["ExecMainStatus"])
	return st, nil
}

// terminal reports whether the unit finished and whether it succeeded.
func (st unitStatus) terminal() (done, ok bool, why string) {
	switch {
	case st.LoadState == "not-found":
		return true, false, "unit vanished (host rebooted?)"
	case st.ActiveState == "active" && st.SubState == "exited",
		st.ActiveState == "inactive", st.ActiveState == "failed":
		if st.ExecMainStatus == 0 && (st.Result == "success" || st.Result == "") && st.ActiveState != "failed" {
			return true, true, ""
		}
		return true, false, "exit status " + strconv.Itoa(st.ExecMainStatus) + " (result " + st.Result + ")"
	}
	return false, false, ""
}

// journalTail reads the last lines the unit logged.
func (m *jobManager) journalTail(ctx context.Context, unit string) string {
	res, err := m.s.deps.Runner.Run(ctx, sys.Cmd{Name: "journalctl", Args: []string{"--no-pager", "-o", "cat", "-n", strconv.Itoa(journalLines), "-u", unit}})
	if err != nil {
		return ""
	}
	return tail(string(res.Stdout), MaxJobOutput)
}

func (m *jobManager) poll(j *Job) {
	defer m.wg.Done()
	ctx := m.ctx
	clock := m.s.deps.Clock
	for {
		select {
		case <-ctx.Done():
			return
		case <-clock.After(m.s.cfg.JobPoll):
		}
		m.mu.Lock()
		unit, deadline, kill := j.Unit, j.Deadline, j.KillOnDeadline
		m.mu.Unlock()
		st, err := m.showUnit(ctx, unit)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			m.s.log.Warn("poll job unit", "unit", unit, "err", err)
		}
		done, ok, why := st.terminal()
		if err != nil {
			done = false
		}
		if !done && !deadline.IsZero() && clock.Now().After(deadline) {
			if kill {
				_, _ = m.s.deps.Runner.Run(ctx, sys.Cmd{Name: "systemctl", Args: []string{"stop", unit}})
			}
			done, ok, why = true, false, "timed out"
			if !kill {
				why += " (unit " + unit + " left running)"
			}
		}
		if !done {
			continue
		}
		out := m.journalTail(ctx, unit)
		_, _ = m.s.deps.Runner.Run(ctx, sys.Cmd{Name: "systemctl", Args: []string{"stop", unit}})
		_, _ = m.s.deps.Runner.Run(ctx, sys.Cmd{Name: "systemctl", Args: []string{"reset-failed", unit}})
		m.mu.Lock()
		j.Output = out
		hook := m.onDone[j.ID]
		snap := j.clone()
		m.mu.Unlock()
		var res any
		var ferr error
		if !ok {
			ferr = contracts.Errf(contracts.ErrInternal, unit+": "+why)
		}
		if hook != nil {
			hres, herr := hook(ctx, snap, ok)
			res = hres
			if herr != nil {
				ferr = herr
			}
		}
		m.mu.Lock()
		m.finishLocked(j, res, ferr)
		m.mu.Unlock()
		return
	}
}

// load reads the job journal: running unit jobs are resumed, running
// in-process jobs are marked failed.
func (m *jobManager) load() []string {
	var list []*Job
	if _, err := sys.LoadJSON(m.s.deps.FS, m.path, &list); err != nil {
		m.s.log.Warn("load job journal", "err", err)
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var resumed []string
	m.jobs = nil
	for _, j := range list {
		if j == nil || j.ID == "" {
			continue
		}
		m.jobs = append(m.jobs, j)
	}
	m.pruneLocked(m.s.deps.Clock.Now())
	for _, j := range m.jobs {
		if j.State != JobRunning {
			continue
		}
		if j.Unit == "" || m.running != "" {
			now := m.s.deps.Clock.Now()
			j.State, j.FinishedAt = JobFailed, &now
			j.Error = unavailable("interrupted by agent restart").(*contracts.Error)
			continue
		}
		m.running = j.ID
		if j.Kind == KindActivate || j.Kind == KindRollback {
			m.onDone[j.ID] = m.s.updateDone
		} else if j.Kind == KindPackages {
			m.onDone[j.ID] = m.s.packagesDone
		}
		resumed = append(resumed, j.ID)
		m.wg.Add(1)
		go m.poll(j)
	}
	m.saveLocked()
	return resumed
}

func (m *jobManager) list() []*Job {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Job, 0, len(m.jobs))
	for i := len(m.jobs) - 1; i >= 0; i-- {
		c := m.jobs[i].clone()
		c.Output = ""
		out = append(out, c)
	}
	return out
}

// get returns one job; a running unit job gets a fresh journal tail.
func (m *jobManager) get(ctx context.Context, id string) (*Job, error) {
	m.mu.Lock()
	var j *Job
	for _, x := range m.jobs {
		if x.ID == id {
			j = x
		}
	}
	if j == nil {
		m.mu.Unlock()
		return nil, notFound("job " + id + " not found")
	}
	unit, running := j.Unit, j.State == JobRunning
	m.mu.Unlock()
	if running && unit != "" {
		out := m.journalTail(ctx, unit)
		m.mu.Lock()
		if j.State == JobRunning && out != "" {
			j.Output = out
		}
		m.mu.Unlock()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return j.clone(), nil
}

func (m *jobManager) close() {
	m.cancel()
	m.wg.Wait()
}

// parseKV parses `systemctl show` / `timedatectl show` key=value output.
func parseKV(b []byte) map[string]string {
	kv := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimRight(line, "\r"), "="); ok && k != "" {
			kv[k] = v
		}
	}
	return kv
}
