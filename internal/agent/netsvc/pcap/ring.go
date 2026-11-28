package pcap

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// RingSpec configures a pre-trigger capture ring. The ring holds at most
// FileMB*FileCount MB on disk (tcpdump -C/-W); the effective pre-window is
// the shorter of PreWindow and what the ring holds at the current traffic
// rate.
type RingSpec struct {
	ID         string             `json:"id"`
	Interface  string             `json:"interface"`
	Filter     string             `json:"filter,omitempty"`
	PreWindow  contracts.Duration `json:"pre_window"`            // kept before the trigger
	PostWindow contracts.Duration `json:"post_window,omitempty"` // captured after the trigger
	FileMB     int                `json:"file_mb,omitempty"`     // tcpdump -C (millions of bytes), default 8
	FileCount  int                `json:"file_count,omitempty"`  // tcpdump -W, default 8
	Snaplen    int                `json:"snaplen,omitempty"`
	Rearm      bool               `json:"rearm,omitempty"`      // restart the ring after each trigger
	Persistent bool               `json:"persistent,omitempty"` // restore after agent restart
}

func (s RingSpec) quotaBytes() int64 { return int64(s.FileMB) * 1_000_000 * int64(s.FileCount) }

// Ring states.
const (
	RingArmed     = "armed"
	RingTriggered = "triggered"
	RingMerging   = "merging"
	RingDone      = "done"
	RingStopped   = "stopped"
	RingFailed    = "failed"
)

// RingOutput is one merged trigger result.
type RingOutput struct {
	File        string     `json:"file"` // base name in FilesDir
	TriggeredAt time.Time  `json:"triggered_at"`
	Stats       MergeStats `json:"stats"`
	Error       string     `json:"error,omitempty"`
}

// Ring is the status of a pre-trigger ring.
type Ring struct {
	Spec        RingSpec     `json:"spec"`
	State       string       `json:"state"`
	StartedAt   time.Time    `json:"started_at"`
	TriggeredAt time.Time    `json:"triggered_at,omitzero"`
	QuotaBytes  int64        `json:"quota_bytes"`
	Outputs     []RingOutput `json:"outputs,omitempty"`
	Error       string       `json:"error,omitempty"`
}

type ring struct {
	spec        RingSpec
	filter      []string
	state       string
	sup         *sys.Supervisor
	startedAt   time.Time
	triggeredAt time.Time
	outputs     []RingOutput
	err         string
	cancel      chan struct{} // closed by stop/delete
	idle        chan struct{} // closed when no trigger goroutine is pending
}

func (r *ring) active() bool {
	return r.state == RingArmed || r.state == RingTriggered || r.state == RingMerging
}

func (r *ring) view() Ring {
	return Ring{Spec: r.spec, State: r.state, StartedAt: r.startedAt, TriggeredAt: r.triggeredAt,
		QuotaBytes: r.spec.quotaBytes(), Outputs: append([]RingOutput(nil), r.outputs...), Error: r.err}
}

func ringArgs(spec RingSpec, dir, runAs string, filter []string) []string {
	args := []string{"-i", spec.Interface, "-n", "-U", "-Z", runAs}
	if spec.Snaplen > 0 {
		args = append(args, "-s", strconv.Itoa(spec.Snaplen))
	}
	args = append(args, "-C", strconv.Itoa(spec.FileMB), "-W", strconv.Itoa(spec.FileCount), "-w", path.Join(dir, ringBase))
	if len(filter) > 0 {
		args = append(args, "--")
		args = append(args, filter...)
	}
	return args
}

// ringBase is the -w name; tcpdump appends a (zero-padded) file number.
const ringBase = "ring.pcap"

func (m *Manager) ringDir(id string) string { return path.Join(m.cfg.RingDir, id) }

func (m *Manager) normalizeRing(spec *RingSpec) ([]string, error) {
	l := m.cfg.Limits
	if !sys.ValidID(spec.ID) {
		return nil, contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("invalid ring id %q", spec.ID))
	}
	if err := validIface(spec.Interface); err != nil {
		return nil, err
	}
	toks, err := validateFilterSyntax(spec.Filter)
	if err != nil {
		return nil, err
	}
	if spec.FileMB == 0 {
		spec.FileMB = 8
	}
	if spec.FileCount == 0 {
		spec.FileCount = 8
	}
	switch {
	case spec.PreWindow <= 0:
		return nil, contracts.Errf(contracts.ErrInvalid, "pre_window must be positive")
	case spec.PostWindow < 0:
		return nil, contracts.Errf(contracts.ErrInvalid, "post_window must not be negative")
	case spec.PreWindow > l.MaxWindow || spec.PostWindow > l.MaxWindow:
		return nil, contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("pre/post window exceeds limit %s", time.Duration(l.MaxWindow)))
	case spec.FileMB < 1 || spec.FileMB > l.MaxRingFileMB:
		return nil, contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("file_mb must be 1..%d", l.MaxRingFileMB))
	case spec.FileCount < 2 || spec.FileCount > l.MaxRingFiles:
		return nil, contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("file_count must be 2..%d", l.MaxRingFiles))
	case spec.Snaplen < 0 || spec.Snaplen > MaxPacketLen:
		return nil, contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("snaplen must be 0..%d", MaxPacketLen))
	}
	return toks, nil
}

// StartRing validates spec, applies admission control (concurrency and ring
// disk quota) and starts the tcpdump ring.
func (m *Manager) StartRing(ctx context.Context, spec RingSpec) (Ring, error) {
	toks, err := m.normalizeRing(&spec)
	if err != nil {
		return Ring{}, err
	}
	if len(toks) > 0 {
		if _, err := m.ValidateFilter(ctx, spec.Interface, spec.Filter); err != nil {
			return Ring{}, err
		}
	}
	m.mu.Lock()
	if m.closing {
		m.mu.Unlock()
		return Ring{}, contracts.Errf(contracts.ErrUnavailable, "capture manager is shutting down")
	}
	if old, ok := m.rings[spec.ID]; ok {
		if old.active() {
			m.mu.Unlock()
			return Ring{}, contracts.Errf(contracts.ErrConflict, "ring "+spec.ID+" is already running")
		}
		delete(m.rings, spec.ID)
	}
	if _, ok := m.captures[spec.ID]; ok {
		m.mu.Unlock()
		return Ring{}, contracts.Errf(contracts.ErrConflict, "id "+spec.ID+" is used by a capture")
	}
	if err := m.admitLocked(spec.quotaBytes()); err != nil {
		m.mu.Unlock()
		return Ring{}, err
	}
	if err := m.evictLocked(); err != nil {
		m.mu.Unlock()
		return Ring{}, err
	}
	r := &ring{spec: spec, filter: toks, state: RingArmed, startedAt: m.cfg.Clock.Now(), cancel: make(chan struct{}), idle: make(chan struct{})}
	close(r.idle)
	m.rings[spec.ID] = r
	m.mu.Unlock()

	if err := m.armRing(r); err != nil {
		m.mu.Lock()
		delete(m.rings, spec.ID)
		m.mu.Unlock()
		return Ring{}, err
	}
	m.storePut(KindRing, spec.ID, spec.Persistent, spec)
	m.mu.Lock()
	defer m.mu.Unlock()
	return r.view(), nil
}

// armRing clears stale ring files and starts tcpdump.
func (m *Manager) armRing(r *ring) error {
	dir := m.ringDir(r.spec.ID)
	if err := m.cfg.FS.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	m.removeRingFiles(r.spec.ID)
	args := ringArgs(r.spec, dir, m.cfg.RunAs, r.filter)
	sup := sys.NewSupervisor(sys.SupervisorConfig{
		Name:        "tcpdump-ring:" + r.spec.ID,
		Runner:      m.cfg.Runner,
		Cmd:         func() (sys.Cmd, error) { return sys.Cmd{Name: m.cfg.Tcpdump, Args: args}, nil },
		Clock:       m.cfg.Clock,
		Restart:     sys.RestartOnFailure,
		MaxRestarts: 5,
		Log:         m.cfg.Log,
	})
	if err := sup.Start(m.ctx); err != nil {
		return contracts.Errf(contracts.ErrUnavailable, "start tcpdump ring: "+err.Error())
	}
	m.mu.Lock()
	r.sup = sup
	r.state = RingArmed
	m.mu.Unlock()
	go m.watchRing(r, sup)
	return nil
}

// watchRing marks the ring failed if tcpdump gives up while armed.
func (m *Manager) watchRing(r *ring, sup *sys.Supervisor) {
	<-sup.Done()
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.sup == sup && r.state == RingArmed {
		st := sup.Status()
		if st.State == sys.ProcFailed || st.State == sys.ProcExited {
			r.state = RingFailed
			r.err = "tcpdump exited: " + st.LastError
		}
	}
}

// ringFiles lists the ring's tcpdump files (ring.pcap, ring.pcap0, ring.pcap01, ...).
func (m *Manager) ringFiles(id string) []string {
	dir := m.ringDir(id)
	names, err := m.cfg.FS.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, n := range names {
		if !strings.HasPrefix(n, ringBase) {
			continue
		}
		if suf := n[len(ringBase):]; suf != "" && strings.Trim(suf, "0123456789") != "" {
			continue
		}
		out = append(out, path.Join(dir, n))
	}
	sort.Strings(out)
	return out
}

func (m *Manager) removeRingFiles(id string) {
	for _, f := range m.ringFiles(id) {
		_ = m.cfg.FS.Remove(f)
	}
}

// TriggerRing records a trigger: the ring keeps capturing for the
// post-window, then tcpdump is stopped and the ring files are merged into
// <FilesDir>/<id>-<trigger time>.pcap with packets older than
// trigger-pre_window dropped.
func (m *Manager) TriggerRing(id string) (Ring, error) {
	m.mu.Lock()
	r, ok := m.rings[id]
	if !ok {
		m.mu.Unlock()
		return Ring{}, contracts.Errf(contracts.ErrNotFound, "ring "+id+" not found")
	}
	if r.state != RingArmed {
		m.mu.Unlock()
		return Ring{}, contracts.Errf(contracts.ErrConflict, "ring "+id+" is "+r.state+", not armed")
	}
	r.state = RingTriggered
	r.triggeredAt = m.cfg.Clock.Now()
	r.idle = make(chan struct{})
	sup, trig, idle := r.sup, r.triggeredAt, r.idle
	v := r.view()
	m.mu.Unlock()
	go m.completeTrigger(r, sup, trig, idle)
	return v, nil
}

func (m *Manager) completeTrigger(r *ring, sup *sys.Supervisor, trig time.Time, idle chan struct{}) {
	defer close(idle)
	if r.spec.PostWindow > 0 {
		select {
		case <-m.cfg.Clock.After(time.Duration(r.spec.PostWindow)):
		case <-r.cancel:
			return
		}
	}
	sup.Stop()
	m.mu.Lock()
	if r.state != RingTriggered {
		m.mu.Unlock()
		return
	}
	r.state = RingMerging
	m.mu.Unlock()

	out := m.mergeRing(r.spec.ID, trig, trig.Add(-time.Duration(r.spec.PreWindow)))
	m.removeRingFiles(r.spec.ID)

	m.mu.Lock()
	r.outputs = append(r.outputs, out)
	if len(r.outputs) > MaxOutputsPerRing {
		r.outputs = r.outputs[len(r.outputs)-MaxOutputsPerRing:]
	}
	cancelled := false
	select {
	case <-r.cancel:
		cancelled = true
	default:
	}
	rearm := r.spec.Rearm && !cancelled && !m.closing
	if !rearm {
		r.state = RingDone
		if cancelled {
			r.state = RingStopped
		}
	}
	m.mu.Unlock()
	if rearm {
		if err := m.armRing(r); err != nil {
			m.mu.Lock()
			r.state, r.err = RingFailed, err.Error()
			m.mu.Unlock()
		}
		return
	}
	if !cancelled {
		m.storeDelete(KindRing, r.spec.ID)
	}
}

// mergeRing merges the ring files into one output file.
func (m *Manager) mergeRing(id string, trig, cutoff time.Time) RingOutput {
	name := id + "-" + trig.UTC().Format("20060102T150405Z") + ".pcap"
	for i := 1; sys.Exists(m.cfg.FS, path.Join(m.cfg.FilesDir, name)); i++ {
		name = id + "-" + trig.UTC().Format("20060102T150405Z") + "-" + strconv.Itoa(i) + ".pcap"
	}
	out := RingOutput{File: name, TriggeredAt: trig}
	files := m.ringFiles(id)
	var readers []io.Reader
	var closers []io.Closer
	defer func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}()
	for _, f := range files {
		rc, err := m.cfg.Files.Open(f)
		if err != nil {
			continue
		}
		closers = append(closers, rc)
		readers = append(readers, rc)
	}
	if err := m.cfg.FS.MkdirAll(m.cfg.FilesDir, 0o750); err != nil {
		out.Error = err.Error()
		return out
	}
	dst := path.Join(m.cfg.FilesDir, name)
	wc, err := m.cfg.Files.Create(dst)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	bw := bufio.NewWriterSize(wc, 64<<10)
	st, err := Merge(bw, readers, cutoff)
	out.Stats = st
	if ferr := bw.Flush(); err == nil {
		err = ferr
	}
	if cerr := wc.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		out.Error = err.Error()
		_ = m.cfg.FS.Remove(dst)
	}
	return out
}

func (m *Manager) getRing(id string) (*ring, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rings[id]
	if !ok {
		return nil, contracts.Errf(contracts.ErrNotFound, "ring "+id+" not found")
	}
	return r, nil
}

// stopRing cancels a pending trigger, stops tcpdump and removes ring files.
func (m *Manager) stopRing(r *ring) {
	m.mu.Lock()
	select {
	case <-r.cancel:
	default:
		close(r.cancel)
	}
	sup, idle := r.sup, r.idle
	m.mu.Unlock()
	if sup != nil {
		sup.Stop()
	}
	<-idle
	m.mu.Lock()
	if r.active() {
		r.state = RingStopped
	}
	m.mu.Unlock()
	m.removeRingFiles(r.spec.ID)
}

// StopRing stops a ring without merging. Merged outputs remain.
func (m *Manager) StopRing(id string) (Ring, error) {
	r, err := m.getRing(id)
	if err != nil {
		return Ring{}, err
	}
	m.stopRing(r)
	m.storeDelete(KindRing, id)
	m.mu.Lock()
	defer m.mu.Unlock()
	return r.view(), nil
}

// GetRing returns one ring.
func (m *Manager) GetRing(id string) (Ring, error) {
	r, err := m.getRing(id)
	if err != nil {
		return Ring{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return r.view(), nil
}

// ListRings returns all rings sorted by id.
func (m *Manager) ListRings() []Ring {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Ring, 0, len(m.rings))
	for _, r := range m.rings {
		out = append(out, r.view())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Spec.ID < out[j].Spec.ID })
	return out
}

// DeleteRing stops the ring and forgets it (merged output files remain).
func (m *Manager) DeleteRing(id string) error {
	r, err := m.getRing(id)
	if err != nil {
		return err
	}
	m.stopRing(r)
	m.mu.Lock()
	delete(m.rings, id)
	m.mu.Unlock()
	if m.cfg.Store != nil {
		_ = m.cfg.Store.Delete(KindRing, id)
	}
	return nil
}
