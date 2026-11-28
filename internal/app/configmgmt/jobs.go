package configmgmt

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// JobState is the state of an async job.
type JobState string

const (
	JobQueued    JobState = "queued"
	JobRunning   JobState = "running"
	JobSucceeded JobState = "succeeded"
	JobFailed    JobState = "failed"
)

// Job is an async capture or deploy operation.
type Job struct {
	ID         string           `json:"id"`
	Kind       string           `json:"kind"` // capture | deploy
	DeviceID   string           `json:"device_id"`
	State      JobState         `json:"state"`
	CreatedAt  time.Time        `json:"created_at"`
	StartedAt  *time.Time       `json:"started_at,omitempty"`
	FinishedAt *time.Time       `json:"finished_at,omitempty"`
	ConfigID   string           `json:"config_id,omitempty"` // capture result
	ChangeID   string           `json:"change_id,omitempty"` // deploy
	Error      *contracts.Error `json:"error,omitempty"`
}

type jobEntry struct {
	job  Job
	done chan struct{}
}

// jobManager runs jobs with bounded concurrency, one job per device at a
// time, and a bounded job table.
type jobManager struct {
	mu      sync.Mutex
	jobs    map[string]*jobEntry
	busy    map[string]string // device -> job id
	sem     chan struct{}
	max     int
	now     func() time.Time
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	closing bool
}

func newJobManager(concurrency, maxJobs int, now func() time.Time) *jobManager {
	ctx, cancel := context.WithCancel(context.Background())
	return &jobManager{
		jobs: map[string]*jobEntry{}, busy: map[string]string{},
		sem: make(chan struct{}, concurrency), max: maxJobs, now: now, ctx: ctx, cancel: cancel,
	}
}

// evictLocked removes the oldest finished jobs until there is room.
func (m *jobManager) evictLocked() bool {
	if len(m.jobs) < m.max {
		return true
	}
	var fin []*jobEntry
	for _, e := range m.jobs {
		if e.job.State == JobSucceeded || e.job.State == JobFailed {
			fin = append(fin, e)
		}
	}
	sort.Slice(fin, func(i, j int) bool { return fin[i].job.CreatedAt.Before(fin[j].job.CreatedAt) })
	for _, e := range fin {
		if len(m.jobs) < m.max {
			break
		}
		delete(m.jobs, e.job.ID)
	}
	return len(m.jobs) < m.max
}

// start registers and launches fn. fn returns (configID, changeID, error).
func (m *jobManager) start(kind, device, changeID string, fn func(ctx context.Context) (string, error)) (Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing {
		return Job{}, contracts.Errf(contracts.ErrUnavailable, "shutting down")
	}
	if id, ok := m.busy[device]; ok {
		return Job{}, &contracts.Error{Code: contracts.ErrConflict, Message: "another config job is running for this device", Details: map[string]any{"job_id": id}}
	}
	if !m.evictLocked() {
		return Job{}, contracts.Errf(contracts.ErrResourceLimit, "too many config jobs")
	}
	e := &jobEntry{job: Job{ID: newID("job_"), Kind: kind, DeviceID: device, State: JobQueued, CreatedAt: m.now(), ChangeID: changeID}, done: make(chan struct{})}
	m.jobs[e.job.ID] = e
	m.busy[device] = e.job.ID
	m.wg.Add(1)
	go m.run(e, fn)
	return e.job, nil
}

func (m *jobManager) run(e *jobEntry, fn func(ctx context.Context) (string, error)) {
	defer m.wg.Done()
	defer close(e.done)
	select {
	case m.sem <- struct{}{}:
	case <-m.ctx.Done():
		m.finish(e, "", contracts.Errf(contracts.ErrUnavailable, "shutting down"))
		return
	}
	defer func() { <-m.sem }()
	if m.ctx.Err() != nil {
		m.finish(e, "", contracts.Errf(contracts.ErrUnavailable, "shutting down"))
		return
	}
	m.mu.Lock()
	t := m.now()
	e.job.State, e.job.StartedAt = JobRunning, &t
	m.mu.Unlock()
	id, err := fn(m.ctx)
	m.finish(e, id, err)
}

func (m *jobManager) finish(e *jobEntry, id string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.now()
	e.job.FinishedAt = &t
	if e.job.Kind == "capture" {
		e.job.ConfigID = id
	}
	if err != nil {
		e.job.State = JobFailed
		if ce, ok := asContractErr(err); ok {
			e.job.Error = ce
		} else {
			e.job.Error = contracts.Errf(contracts.ErrInternal, err.Error())
		}
	} else {
		e.job.State = JobSucceeded
	}
	if m.busy[e.job.DeviceID] == e.job.ID {
		delete(m.busy, e.job.DeviceID)
	}
}

func (m *jobManager) get(id string) (Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.jobs[id]
	if !ok {
		return Job{}, contracts.Errf(contracts.ErrNotFound, "job not found")
	}
	return e.job, nil
}

func (m *jobManager) list() []Job {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Job, 0, len(m.jobs))
	for _, e := range m.jobs {
		out = append(out, e.job)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out
}

func (m *jobManager) wait(ctx context.Context, id string) (Job, error) {
	m.mu.Lock()
	e, ok := m.jobs[id]
	m.mu.Unlock()
	if !ok {
		return Job{}, contracts.Errf(contracts.ErrNotFound, "job not found")
	}
	select {
	case <-e.done:
	case <-ctx.Done():
		return Job{}, ctx.Err()
	}
	return m.get(id)
}

func (m *jobManager) close() {
	m.mu.Lock()
	m.closing = true
	m.mu.Unlock()
	m.cancel()
	m.wg.Wait()
}

// StartCapture runs Capture as an async job.
func (s *Service) StartCapture(ctx context.Context, req CaptureRequest) (Job, error) {
	if !ValidDeviceID(req.DeviceID) {
		return Job{}, contracts.Errf(contracts.ErrInvalid, "invalid device_id")
	}
	if req.Reason != "" && (!req.Reason.valid() || req.Reason == ReasonCandidate) {
		return Job{}, contracts.Errf(contracts.ErrInvalid, "reason must be manual, pre-change or scheduled")
	}
	return s.jobs.start("capture", req.DeviceID, "", func(jctx context.Context) (string, error) {
		m, err := s.Capture(jctx, req)
		return m.ID, err
	})
}

// StartDeploy validates the request synchronously (state, backup
// acknowledgement, risk/approval, candidate integrity) and runs the deploy,
// verification and any rollback as an async job.
func (s *Service) StartDeploy(ctx context.Context, req DeployRequest) (Job, error) {
	ch, err := s.prepareDeploy(ctx, req)
	if err != nil {
		return Job{}, err
	}
	return s.jobs.start("deploy", ch.DeviceID, ch.ID, func(jctx context.Context) (string, error) {
		out := s.runDeploy(jctx, ch, req)
		if out.State == StateSucceeded {
			return "", nil
		}
		return "", &contracts.Error{Code: contracts.ErrConflict, Message: "change " + string(out.State) + ": " + out.Error,
			Details: map[string]any{"change_id": out.ID, "state": string(out.State)}}
	})
}

// Job returns a job by id.
func (s *Service) Job(id string) (Job, error) { return s.jobs.get(id) }

// Jobs lists retained jobs, newest first.
func (s *Service) Jobs() []Job { return s.jobs.list() }

// WaitJob blocks until the job finishes or ctx ends.
func (s *Service) WaitJob(ctx context.Context, id string) (Job, error) { return s.jobs.wait(ctx, id) }

// GetChange returns a change record.
func (s *Service) GetChange(ctx context.Context, id string) (*Change, error) {
	return s.d.Changes.Get(ctx, id)
}

// ListChanges lists change records, newest first.
func (s *Service) ListChanges(ctx context.Context, deviceID, cursor string, limit int) (contracts.Page[*Change], error) {
	return s.d.Changes.List(ctx, deviceID, cursor, limit)
}
