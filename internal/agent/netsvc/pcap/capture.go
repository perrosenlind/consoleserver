package pcap

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// CaptureSpec is a capture request.
type CaptureSpec struct {
	ID        string             `json:"id,omitempty"`
	Interface string             `json:"interface"`
	Filter    string             `json:"filter,omitempty"`
	Duration  contracts.Duration `json:"duration,omitempty"`  // time limit
	MaxBytes  int64              `json:"max_bytes,omitempty"` // size limit (default and cap: Limits.MaxCaptureBytes)
	Count     int                `json:"count,omitempty"`     // packet count limit (tcpdump -c)
	Snaplen   int                `json:"snaplen,omitempty"`   // 0 = tcpdump default
	// Background captures may run without a duration/count (bounded only by
	// the size limit) and may be persistent. Foreground captures without a
	// duration or count get Limits.DefaultDuration.
	Background bool `json:"background,omitempty"`
	Persistent bool `json:"persistent,omitempty"` // restore after agent restart (background only)
}

// Capture states.
const (
	StateRunning   = "running"
	StateCompleted = "completed"
	StateStopped   = "stopped"
	StateFailed    = "failed"
)

// Capture is the status of a capture.
type Capture struct {
	Spec       CaptureSpec `json:"spec"`
	State      string      `json:"state"`
	File       string      `json:"file"` // base name in FilesDir
	Bytes      int64       `json:"bytes"`
	StartedAt  time.Time   `json:"started_at"`
	EndedAt    time.Time   `json:"ended_at,omitzero"`
	StopReason string      `json:"stop_reason,omitempty"` // duration, size_limit, count, stopped, shutdown, exited
	Error      string      `json:"error,omitempty"`
}

type capture struct {
	spec      CaptureSpec
	file      string
	sup       *sys.Supervisor
	state     string
	reason    string
	exitErr   error
	bytes     int64
	startedAt time.Time
	endedAt   time.Time
	finished  chan struct{}
	stopOnce  sync.Once
}

func (c *capture) active() bool { return c.state == StateRunning }

func (c *capture) view() Capture {
	v := Capture{Spec: c.spec, State: c.state, File: path.Base(c.file), Bytes: c.bytes,
		StartedAt: c.startedAt, EndedAt: c.endedAt, StopReason: c.reason}
	if c.exitErr != nil && c.state == StateFailed {
		v.Error = c.exitErr.Error()
	}
	return v
}

// captureArgs renders the tcpdump argv (without the binary).
func captureArgs(spec CaptureSpec, file, runAs string, filter []string) []string {
	args := []string{"-i", spec.Interface, "-n", "-U", "-Z", runAs}
	if spec.Snaplen > 0 {
		args = append(args, "-s", strconv.Itoa(spec.Snaplen))
	}
	if spec.Count > 0 {
		args = append(args, "-c", strconv.Itoa(spec.Count))
	}
	args = append(args, "-w", file)
	if len(filter) > 0 {
		args = append(args, "--")
		args = append(args, filter...)
	}
	return args
}

// normalizeCapture validates spec and fills defaults.
func (m *Manager) normalizeCapture(spec *CaptureSpec) ([]string, error) {
	l := m.cfg.Limits
	if err := validIface(spec.Interface); err != nil {
		return nil, err
	}
	if spec.ID != "" && !sys.ValidID(spec.ID) {
		return nil, contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("invalid capture id %q", spec.ID))
	}
	toks, err := validateFilterSyntax(spec.Filter)
	if err != nil {
		return nil, err
	}
	switch {
	case spec.Duration < 0, spec.Count < 0, spec.MaxBytes < 0:
		return nil, contracts.Errf(contracts.ErrInvalid, "duration, count and max_bytes must not be negative")
	case spec.Snaplen < 0 || spec.Snaplen > MaxPacketLen:
		return nil, contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("snaplen must be 0..%d", MaxPacketLen))
	case spec.Duration > l.MaxDuration:
		return nil, contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("duration %s exceeds limit %s", time.Duration(spec.Duration), time.Duration(l.MaxDuration)))
	case spec.MaxBytes > l.MaxCaptureBytes:
		return nil, contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("size limit %d bytes exceeds per-capture cap %d bytes", spec.MaxBytes, l.MaxCaptureBytes))
	case spec.Persistent && !spec.Background:
		return nil, contracts.Errf(contracts.ErrInvalid, "only background captures can be persistent")
	}
	if spec.MaxBytes == 0 {
		spec.MaxBytes = l.MaxCaptureBytes
	}
	if !spec.Background && spec.Duration == 0 && spec.Count == 0 {
		spec.Duration = l.DefaultDuration
	}
	return toks, nil
}

// StartCapture validates spec (including `tcpdump -d` for a filter),
// applies admission control and starts tcpdump.
func (m *Manager) StartCapture(ctx context.Context, spec CaptureSpec) (Capture, error) {
	return m.startCapture(ctx, spec, false)
}

func (m *Manager) startCapture(ctx context.Context, spec CaptureSpec, restored bool) (Capture, error) {
	toks, err := m.normalizeCapture(&spec)
	if err != nil {
		return Capture{}, err
	}
	if len(toks) > 0 {
		if _, err := m.ValidateFilter(ctx, spec.Interface, spec.Filter); err != nil {
			return Capture{}, err
		}
	}
	m.mu.Lock()
	if m.closing {
		m.mu.Unlock()
		return Capture{}, contracts.Errf(contracts.ErrUnavailable, "capture manager is shutting down")
	}
	if spec.ID == "" {
		spec.ID = m.newID("cap")
	}
	if old, ok := m.captures[spec.ID]; ok {
		if old.active() {
			m.mu.Unlock()
			return Capture{}, contracts.Errf(contracts.ErrConflict, "capture "+spec.ID+" is already running")
		}
		delete(m.captures, spec.ID)
	}
	if _, ok := m.rings[spec.ID]; ok {
		m.mu.Unlock()
		return Capture{}, contracts.Errf(contracts.ErrConflict, "id "+spec.ID+" is used by a ring")
	}
	if err := m.admitLocked(0); err != nil {
		m.mu.Unlock()
		return Capture{}, err
	}
	if err := m.evictLocked(); err != nil {
		m.mu.Unlock()
		return Capture{}, err
	}
	now := m.cfg.Clock.Now()
	name := spec.ID + ".pcap"
	if restored {
		name = spec.ID + "-" + now.Format("20060102T150405Z") + ".pcap"
	}
	file := path.Join(m.cfg.FilesDir, name)
	c := &capture{spec: spec, file: file, state: StateRunning, startedAt: now, finished: make(chan struct{})}
	args := captureArgs(spec, file, m.cfg.RunAs, toks)
	c.sup = sys.NewSupervisor(sys.SupervisorConfig{
		Name:    "tcpdump:" + spec.ID,
		Runner:  m.cfg.Runner,
		Cmd:     func() (sys.Cmd, error) { return sys.Cmd{Name: m.cfg.Tcpdump, Args: args}, nil },
		Clock:   m.cfg.Clock,
		Restart: sys.RestartNever,
		Log:     m.cfg.Log,
		OnExit: func(err error) {
			m.mu.Lock()
			c.exitErr = err
			m.mu.Unlock()
		},
	})
	m.captures[spec.ID] = c // reserves the admission slot
	m.mu.Unlock()

	if err := m.cfg.FS.MkdirAll(m.cfg.FilesDir, 0o750); err != nil {
		m.dropCapture(spec.ID)
		return Capture{}, err
	}
	if err := c.sup.Start(m.ctx); err != nil {
		m.dropCapture(spec.ID)
		return Capture{}, contracts.Errf(contracts.ErrUnavailable, "start tcpdump: "+err.Error())
	}
	m.storePut(KindCapture, spec.ID, spec.Persistent, spec)
	go m.watchCapture(c)
	m.mu.Lock()
	defer m.mu.Unlock()
	return c.view(), nil
}

func (m *Manager) dropCapture(id string) {
	m.mu.Lock()
	delete(m.captures, id)
	m.mu.Unlock()
}

// watchCapture enforces duration and size limits and records the outcome.
func (m *Manager) watchCapture(c *capture) {
	var deadline <-chan time.Time
	if c.spec.Duration > 0 {
		deadline = m.cfg.Clock.After(time.Duration(c.spec.Duration))
	}
	for {
		select {
		case <-c.sup.Done():
			m.finishCapture(c)
			return
		case <-deadline:
			deadline = nil
			go m.stopCapture(c, "duration")
		case <-m.cfg.Clock.After(m.cfg.PollInterval):
			if fi, err := m.cfg.FS.Stat(c.file); err == nil {
				m.mu.Lock()
				c.bytes = fi.Size
				m.mu.Unlock()
				if fi.Size >= c.spec.MaxBytes {
					go m.stopCapture(c, "size_limit")
				}
			}
		}
	}
}

func (m *Manager) finishCapture(c *capture) {
	m.mu.Lock()
	if fi, err := m.cfg.FS.Stat(c.file); err == nil {
		c.bytes = fi.Size
	}
	c.endedAt = m.cfg.Clock.Now()
	switch {
	case c.reason == "stopped" || c.reason == "shutdown":
		c.state = StateStopped
	case c.reason != "":
		c.state = StateCompleted
	case c.exitErr == nil:
		c.state = StateCompleted
		c.reason = "exited"
		if c.spec.Count > 0 {
			c.reason = "count"
		}
	default:
		c.state = StateFailed
		c.reason = "error"
	}
	id := c.spec.ID
	m.mu.Unlock()
	m.storeDelete(KindCapture, id)
	close(c.finished)
}

// stopCapture stops c with reason (first reason wins) and waits for it.
func (m *Manager) stopCapture(c *capture, reason string) {
	c.stopOnce.Do(func() {
		m.mu.Lock()
		if c.reason == "" && c.active() {
			c.reason = reason
		}
		m.mu.Unlock()
		c.sup.Stop()
	})
	<-c.finished
}

func (m *Manager) getCapture(id string) (*capture, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.captures[id]
	if !ok {
		return nil, contracts.Errf(contracts.ErrNotFound, "capture "+id+" not found")
	}
	return c, nil
}

// StopCapture stops a running capture (no-op for finished ones).
func (m *Manager) StopCapture(id string) (Capture, error) {
	c, err := m.getCapture(id)
	if err != nil {
		return Capture{}, err
	}
	m.stopCapture(c, "stopped")
	m.mu.Lock()
	defer m.mu.Unlock()
	return c.view(), nil
}

// GetCapture returns one capture.
func (m *Manager) GetCapture(id string) (Capture, error) {
	c, err := m.getCapture(id)
	if err != nil {
		return Capture{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return c.view(), nil
}

// ListCaptures returns all known captures, newest first.
func (m *Manager) ListCaptures() []Capture {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Capture, 0, len(m.captures))
	for _, c := range m.captures {
		out = append(out, c.view())
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.After(out[j].StartedAt)
		}
		return out[i].Spec.ID < out[j].Spec.ID
	})
	return out
}

// DeleteCapture stops the capture if running, forgets it and removes its
// file unless keepFile.
func (m *Manager) DeleteCapture(id string, keepFile bool) error {
	c, err := m.getCapture(id)
	if err != nil {
		return err
	}
	m.stopCapture(c, "stopped")
	m.dropCapture(id)
	if m.cfg.Store != nil {
		_ = m.cfg.Store.Delete(KindCapture, id)
	}
	if !keepFile {
		return m.cfg.FS.Remove(c.file)
	}
	return nil
}
