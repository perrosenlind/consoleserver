package transfer

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// JobState is the lifecycle state of an async transfer.
type JobState string

const (
	JobQueued    JobState = "queued"
	JobRunning   JobState = "running"
	JobSucceeded JobState = "succeeded"
	JobFailed    JobState = "failed"
	JobCanceled  JobState = "canceled"
)

// Job is the public snapshot of an async transfer.
type Job struct {
	ID         string           `json:"id"`
	State      JobState         `json:"state"`
	Request    Request          `json:"request"`
	Source     contracts.Source `json:"source,omitempty"`
	Bytes      int64            `json:"bytes"`
	Total      int64            `json:"total"` // -1 unknown
	Error      *contracts.Error `json:"error,omitempty"`
	CreatedAt  time.Time        `json:"created_at"`
	StartedAt  *time.Time       `json:"started_at,omitempty"`
	FinishedAt *time.Time       `json:"finished_at,omitempty"`
}

// Finished reports whether the job reached a terminal state.
func (j Job) Finished() bool {
	return j.State == JobSucceeded || j.State == JobFailed || j.State == JobCanceled
}

type job struct {
	Job
	prog   *Progress
	cancel context.CancelFunc
	done   chan struct{}
}

// JobManagerConfig bounds the job manager.
type JobManagerConfig struct {
	MaxConcurrent int // default 2
	MaxQueued     int // queued+running cap; default 16
	MaxHistory    int // finished jobs kept; default 100
	Now           func() time.Time
	NewID         func() string
}

// JobManager runs client transfers asynchronously.
type JobManager struct {
	client *Client
	cfg    JobManagerConfig
	sem    chan struct{}
	ctx    context.Context
	stop   context.CancelFunc
	wg     sync.WaitGroup

	mu     sync.Mutex
	jobs   map[string]*job
	active int
}

// NewJobManager returns a manager executing jobs with client.
func NewJobManager(client *Client, cfg JobManagerConfig) *JobManager {
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = 2
	}
	if cfg.MaxQueued <= 0 {
		cfg.MaxQueued = 16
	}
	if cfg.MaxHistory <= 0 {
		cfg.MaxHistory = 100
	}
	if cfg.Now == nil {
		cfg.Now = contracts.Now
	}
	if cfg.NewID == nil {
		cfg.NewID = func() string { return "xfer-" + randHex(8) }
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &JobManager{client: client, cfg: cfg, sem: make(chan struct{}, cfg.MaxConcurrent),
		ctx: ctx, stop: cancel, jobs: map[string]*job{}}
}

// Submit validates and enqueues a transfer.
func (m *JobManager) Submit(req Request, src contracts.Source) (Job, error) {
	if err := req.Validate(); err != nil {
		return Job{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx.Err() != nil {
		return Job{}, contracts.Errf(contracts.ErrUnavailable, "job manager stopped")
	}
	if m.active >= m.cfg.MaxQueued {
		return Job{}, contracts.Errf(contracts.ErrResourceLimit, "too many transfers queued")
	}
	ctx, cancel := context.WithCancel(m.ctx)
	j := &job{Job: Job{ID: m.cfg.NewID(), State: JobQueued, Request: req, Source: src, Total: -1,
		CreatedAt: m.cfg.Now()}, prog: NewProgress(), cancel: cancel, done: make(chan struct{})}
	m.jobs[j.ID] = j
	m.active++
	m.wg.Add(1)
	go m.run(ctx, j)
	m.pruneLocked()
	return m.snapshotLocked(j), nil
}

func (m *JobManager) run(ctx context.Context, j *job) {
	defer m.wg.Done()
	defer close(j.done)
	select {
	case m.sem <- struct{}{}:
	case <-ctx.Done():
		m.finish(j, ctx.Err())
		return
	}
	defer func() { <-m.sem }()
	m.mu.Lock()
	now := m.cfg.Now()
	j.StartedAt = &now
	j.State = JobRunning
	m.mu.Unlock()
	_, err := m.client.Run(ctx, j.Request, j.prog)
	m.finish(j, err)
}

func (m *JobManager) finish(j *job, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.cfg.Now()
	j.FinishedAt = &now
	j.Bytes, j.Total = j.prog.Snapshot()
	switch {
	case err == nil:
		j.State = JobSucceeded
	case errors.Is(err, context.Canceled):
		j.State = JobCanceled
	default:
		j.State = JobFailed
		var ce *contracts.Error
		if !errors.As(err, &ce) {
			ce = &contracts.Error{Code: contracts.ErrInternal, Message: err.Error()}
		}
		j.Error = ce
	}
	m.active--
	j.cancel()
	m.pruneLocked()
}

// pruneLocked drops the oldest finished jobs beyond MaxHistory.
func (m *JobManager) pruneLocked() {
	var fin []*job
	for _, j := range m.jobs {
		if j.Finished() {
			fin = append(fin, j)
		}
	}
	if len(fin) <= m.cfg.MaxHistory {
		return
	}
	sort.Slice(fin, func(a, b int) bool {
		if !fin[a].CreatedAt.Equal(fin[b].CreatedAt) {
			return fin[a].CreatedAt.Before(fin[b].CreatedAt)
		}
		return fin[a].ID < fin[b].ID
	})
	for _, j := range fin[:len(fin)-m.cfg.MaxHistory] {
		delete(m.jobs, j.ID)
	}
}

func (m *JobManager) snapshotLocked(j *job) Job {
	s := j.Job
	if !j.Finished() {
		s.Bytes, s.Total = j.prog.Snapshot()
	}
	return s
}

// Get returns a job snapshot.
func (m *JobManager) Get(id string) (Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return Job{}, contracts.Errf(contracts.ErrNotFound, "transfer not found")
	}
	return m.snapshotLocked(j), nil
}

// List returns all known jobs, newest first.
func (m *JobManager) List() []Job {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Job, 0, len(m.jobs))
	for _, j := range m.jobs {
		out = append(out, m.snapshotLocked(j))
	}
	sort.Slice(out, func(a, b int) bool {
		if !out[a].CreatedAt.Equal(out[b].CreatedAt) {
			return out[a].CreatedAt.After(out[b].CreatedAt)
		}
		return out[a].ID > out[b].ID
	})
	return out
}

// Cancel requests cancellation of a queued or running job.
func (m *JobManager) Cancel(id string) error {
	m.mu.Lock()
	j, ok := m.jobs[id]
	m.mu.Unlock()
	if !ok {
		return contracts.Errf(contracts.ErrNotFound, "transfer not found")
	}
	j.cancel()
	return nil
}

// Wait blocks until the job finishes or ctx is done.
func (m *JobManager) Wait(ctx context.Context, id string) (Job, error) {
	m.mu.Lock()
	j, ok := m.jobs[id]
	m.mu.Unlock()
	if !ok {
		return Job{}, contracts.Errf(contracts.ErrNotFound, "transfer not found")
	}
	select {
	case <-j.done:
	case <-ctx.Done():
		return Job{}, ctx.Err()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshotLocked(j), nil
}

// Close cancels all jobs and waits for them to finish.
func (m *JobManager) Close() {
	m.mu.Lock()
	m.stop()
	m.mu.Unlock()
	m.wg.Wait()
}
