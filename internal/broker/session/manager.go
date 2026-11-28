package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/backend"
	"github.com/perrosenlind/consoleserver/internal/broker/store"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Manager owns all sessions. It implements contracts.Broker.
type Manager struct {
	cfg Config
	log *slog.Logger

	mu        sync.Mutex
	sessions  map[string]*Session
	byAdapter map[string]*Session // serial: adapter id -> session
	openMu    sync.Mutex          // serializes OpenSession (rare; avoids double-open races)
	closed    bool

	audit        chan contracts.Event
	auditDropped atomic.Uint64

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

var _ contracts.Broker = (*Manager)(nil)

// New starts a Manager (sweeper and audit writer goroutines). Call Shutdown.
func New(cfg Config) *Manager {
	cfg.defaults()
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		cfg:       cfg,
		log:       cfg.Logger.With("component", "broker.session"),
		sessions:  map[string]*Session{},
		byAdapter: map[string]*Session{},
		audit:     make(chan contracts.Event, cfg.AuditQueue),
		ctx:       ctx,
		cancel:    cancel,
	}
	m.wg.Add(2)
	go m.sweeper()
	go m.auditWriter()
	return m
}

func newID(prefix string) string {
	var b [10]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

func notFound(id string) error {
	return contracts.Errf(contracts.ErrNotFound, "session not found: "+id)
}

// AuditDropped returns how many audit events were dropped because the queue was full.
func (m *Manager) AuditDropped() uint64 { return m.auditDropped.Load() }

// emitAudit enqueues an audit event without blocking.
func (m *Manager) emitAudit(ev contracts.Event) {
	if ev.ID == "" {
		ev.ID = newID("ev_")
	}
	if ev.TS.IsZero() {
		ev.TS = m.cfg.Now()
	}
	if ev.Severity == "" {
		ev.Severity = "info"
	}
	select {
	case m.audit <- ev:
	default:
		m.auditDropped.Add(1)
		m.log.Warn("audit queue full; event dropped", "type", ev.Type, "session", ev.SessionID)
	}
}

func (m *Manager) auditWriter() {
	defer m.wg.Done()
	write := func(ev contracts.Event) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := m.cfg.Store.AppendEvent(ctx, ev); err != nil {
			m.log.Warn("audit write failed", "err", err, "type", ev.Type)
		}
	}
	for {
		select {
		case ev := <-m.audit:
			write(ev)
		case <-m.ctx.Done():
			for {
				select {
				case ev := <-m.audit:
					write(ev)
				default:
					return
				}
			}
		}
	}
}

func (m *Manager) sweeper() {
	defer m.wg.Done()
	t := time.NewTicker(m.cfg.SweepInterval)
	defer t.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-t.C:
			m.Sweep()
		}
	}
}

// cursorPersistEvery bounds periodic cursor writes (SD-card wear); cursors
// are always written on close/shutdown. A stale cursor only re-delivers
// output after a crash, it never loses any.
var cursorPersistEvery = 10 * time.Second

// Sweep expires config locks and persists agent cursors. It runs
// periodically; tests may call it directly.
func (m *Manager) Sweep() {
	for _, s := range m.list() {
		s.lock.Sweep()
		s.persistCursorEvery(cursorPersistEvery)
	}
}

func (m *Manager) list() []*Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].created.Before(out[j].created) })
	return out
}

func (m *Manager) get(id string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return nil, notFound(id)
	}
	return s, nil
}

// Session returns the live session object (for in-process integrations).
func (m *Manager) Session(id string) (*Session, error) { return m.get(id) }

func (m *Manager) ListSessions(context.Context) ([]contracts.Session, error) {
	ss := m.list()
	out := make([]contracts.Session, 0, len(ss))
	for _, s := range ss {
		out = append(out, s.Snapshot())
	}
	return out, nil
}

func (m *Manager) GetSession(_ context.Context, id string) (contracts.Session, error) {
	s, err := m.get(id)
	if err != nil {
		return contracts.Session{}, err
	}
	return s.Snapshot(), nil
}

// OpenSession opens (or for serial, returns the existing) session.
func (m *Manager) OpenSession(ctx context.Context, req contracts.OpenSessionRequest) (contracts.Session, error) {
	return m.open(ctx, req, nil)
}

// restoreOpts re-creates a session after a broker restart with its old id
// and a session seq continuing after the persisted head.
type restoreOpts struct {
	id       string
	startSeq uint64
	created  time.Time
	mode     contracts.TXMode
	seed     []contracts.Frame // ring frames retained at suspend (ring snapshot)
}

func (m *Manager) open(ctx context.Context, req contracts.OpenSessionRequest, ro *restoreOpts) (contracts.Session, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return contracts.Session{}, contracts.Errf(contracts.ErrUnavailable, "broker shutting down")
	}
	n := len(m.sessions)
	m.mu.Unlock()

	if req.Cols < 0 || req.Rows < 0 || req.Cols > 1000 || req.Rows > 1000 {
		return contracts.Session{}, contracts.Errf(contracts.ErrInvalid, "invalid terminal size")
	}
	var (
		ep        backend.Endpoint
		adapter   AdapterInfo
		logKey    string
		portEP    *backend.PortEndpoint
		cursorKey string
	)
	switch req.Kind {
	case contracts.KindSerial:
		// Serial opens are serialized so one physical port never gets two
		// sessions; network dials do not take this lock.
		m.openMu.Lock()
		defer m.openMu.Unlock()
		a, err := m.cfg.Adapters.ResolveAdapter(ctx, req.Target)
		if err != nil {
			return contracts.Session{}, err
		}
		req.Target = a.ID // the session target is always the adapter id
		m.mu.Lock()
		existing := m.byAdapter[a.ID]
		m.mu.Unlock()
		if existing != nil {
			return existing.Snapshot(), nil
		}
		if n >= m.cfg.MaxSessions {
			return contracts.Session{}, contracts.Errf(contracts.ErrResourceLimit, "too many sessions")
		}
		if m.cfg.Backend == nil {
			return contracts.Session{}, contracts.Errf(contracts.ErrUnavailable, "no port backend configured")
		}
		info, err := m.cfg.Backend.OpenPort(ctx, a.Key, contracts.PortOpenRequest{Settings: a.Settings})
		if err != nil {
			return contracts.Session{}, err
		}
		start, startEpoch := info.HeadSeq, ""
		if c, ok, err := m.cfg.Store.GetAgentCursor(ctx, a.Key); err == nil && ok {
			switch {
			case c.Epoch != "":
				// Broker restart: resume without losing agent-buffered
				// output. The endpoint compares the epoch with the
				// stream's: if the agent restarted meanwhile it resumes
				// from the new ring's tail with an agent_restarted gap.
				// If c fell behind the ring tail the agent reports the
				// loss with an explicit gap frame.
				start, startEpoch = c.Seq, c.Epoch
			case c.Seq <= info.HeadSeq:
				// Legacy cursor without epoch: best effort (a cursor
				// above the head means the agent restarted).
				start = c.Seq
			}
		}
		key := a.Key
		var pe *backend.PortEndpoint
		pe = backend.NewPortEndpoint(m.cfg.Backend, key, backend.PortEndpointOptions{
			StartSeq:   start,
			StartEpoch: startEpoch,
			Settings:   info.Settings,
			Lines:      info.Lines,
			Logger:     m.cfg.Logger,
			// After an agent restart, reopen with the settings currently in
			// effect (possibly changed via ApplySettings) and restore lines.
			Reopen: func(ctx context.Context) (contracts.PortInfo, error) {
				st, lines := pe.Settings()
				pi, err := m.cfg.Backend.OpenPort(ctx, key, contracts.PortOpenRequest{Settings: st})
				if err == nil && (lines.DTR != pi.Lines.DTR || lines.RTS != pi.Lines.RTS) {
					_ = m.cfg.Backend.SetLines(ctx, key, lines)
				}
				return pi, err
			},
		})
		portEP = pe
		ep, adapter, logKey, cursorKey = portEP, a, a.ID, key
	case contracts.KindShell:
		if n >= m.cfg.MaxSessions {
			return contracts.Session{}, contracts.Errf(contracts.ErrResourceLimit, "too many sessions")
		}
		if m.cfg.Backend == nil {
			return contracts.Session{}, contracts.Errf(contracts.ErrUnavailable, "no port backend configured")
		}
		preq := m.cfg.PTY
		preq.Cols, preq.Rows = orDefault(req.Cols, 80), orDefault(req.Rows, 24)
		info, err := m.cfg.Backend.OpenPTY(ctx, preq)
		if err != nil {
			return contracts.Session{}, err
		}
		portEP = backend.NewPortEndpoint(m.cfg.Backend, info.Key, backend.PortEndpointOptions{StartSeq: info.HeadSeq, Logger: m.cfg.Logger})
		ep, logKey = portEP, "shell-local" // ADR-015
		if req.Target == "" {
			req.Target = "local"
		}
	case contracts.KindSSH, contracts.KindTelnet:
		if n >= m.cfg.MaxSessions {
			return contracts.Session{}, contracts.Errf(contracts.ErrResourceLimit, "too many sessions")
		}
		if m.cfg.NetDial == nil {
			return contracts.Session{}, contracts.Errf(contracts.ErrInvalid, string(req.Kind)+" sessions are not configured")
		}
		if req.Target == "" {
			return contracts.Session{}, contracts.Errf(contracts.ErrInvalid, "target required")
		}
		e, err := m.cfg.NetDial(ctx, req)
		if err != nil {
			return contracts.Session{}, err
		}
		ep, logKey = e, string(req.Kind)+"-"+sanitize(req.Target)
		if m.cfg.NetLogKey != nil {
			if k := m.cfg.NetLogKey(req); k != "" {
				logKey = sanitize(k)
			}
		}
	default:
		return contracts.Session{}, contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("unknown session kind %q", req.Kind))
	}

	s := m.newSession(req, ep, adapter, logKey, ro)
	s.portEP, s.cursorKey = portEP, cursorKey
	s.creds = req.Credentials
	m.mu.Lock()
	if m.closed || len(m.sessions) >= m.cfg.MaxSessions {
		closed := m.closed
		m.mu.Unlock()
		// Lost a race with Shutdown or other opens. Serial ports are left
		// open in the agent (they may predate this call); others are closed.
		if req.Kind != contracts.KindSerial {
			cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = ep.Close(cctx)
			cancel()
		}
		req.Credentials.Zero()
		if closed {
			return contracts.Session{}, contracts.Errf(contracts.ErrUnavailable, "broker shutting down")
		}
		return contracts.Session{}, contracts.Errf(contracts.ErrResourceLimit, "too many sessions")
	}
	m.sessions[s.id] = s
	if req.Kind == contracts.KindSerial {
		m.byAdapter[adapter.ID] = s
	}
	m.mu.Unlock()
	s.start()
	_ = m.cfg.Store.SaveSession(ctx, s.record(nil))
	typ := "session.opened"
	if ro != nil {
		typ = "session.restored"
	}
	m.emitAudit(contracts.Event{Category: "audit", Type: typ, SessionID: s.id, AdapterID: adapter.ID,
		Source: req.Principal.Source, Message: fmt.Sprintf("%s session opened (%s)", req.Kind, req.Target),
		Data: map[string]any{"kind": string(req.Kind), "target": req.Target, "by": req.Principal.Name, "client_id": req.Principal.ClientID}})
	return s.Snapshot(), nil
}

func orDefault(v, d int) int {
	if v <= 0 {
		return d
	}
	return v
}

// sanitize makes s safe as a single path component.
func sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		return "unknown"
	}
	return out
}

func (m *Manager) remove(s *Session) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessions[s.id] == s {
		delete(m.sessions, s.id)
	}
	if s.adapter.ID != "" && m.byAdapter[s.adapter.ID] == s {
		delete(m.byAdapter, s.adapter.ID)
	}
}

func (m *Manager) CloseSession(ctx context.Context, id string, p contracts.Principal) error {
	s, err := m.get(id)
	if err != nil {
		return err
	}
	s.close(ctx, "closed by "+principalName(p), p, true)
	return nil
}

func principalName(p contracts.Principal) string {
	if p.ClientID != "" {
		return p.Name + "/" + p.ClientID
	}
	if p.Name == "" {
		return "unknown"
	}
	return p.Name
}

func (m *Manager) Attach(ctx context.Context, id string, p contracts.Principal, fromSeq uint64, interactive bool) (contracts.Subscription, error) {
	s, err := m.get(id)
	if err != nil {
		return nil, err
	}
	return s.attach(ctx, p, fromSeq, interactive)
}

func (m *Manager) Send(ctx context.Context, id string, req contracts.TXRequest) error {
	s, err := m.get(id)
	if err != nil {
		return err
	}
	return s.send(ctx, req)
}

func (m *Manager) Resize(ctx context.Context, id string, cols, rows int) error {
	s, err := m.get(id)
	if err != nil {
		return err
	}
	return s.resize(ctx, cols, rows)
}

func (m *Manager) SetTXMode(_ context.Context, id string, mode contracts.TXMode, owner string, p contracts.Principal) error {
	s, err := m.get(id)
	if err != nil {
		return err
	}
	return s.setTXMode(mode, owner, p)
}

func (m *Manager) AcquireConfigLock(_ context.Context, id string, p contracts.Principal, ttl time.Duration) (contracts.Lease, error) {
	s, err := m.get(id)
	if err != nil {
		return contracts.Lease{}, err
	}
	return s.lock.Acquire(p, ttl)
}

func (m *Manager) HeartbeatConfigLock(_ context.Context, id string, p contracts.Principal) (contracts.Lease, error) {
	s, err := m.get(id)
	if err != nil {
		return contracts.Lease{}, err
	}
	return s.lock.Heartbeat(p)
}

func (m *Manager) ReleaseConfigLock(_ context.Context, id string, p contracts.Principal) error {
	s, err := m.get(id)
	if err != nil {
		return err
	}
	return s.lock.Release(p)
}

func (m *Manager) ForceReleaseConfigLock(_ context.Context, id string, p contracts.Principal) error {
	s, err := m.get(id)
	if err != nil {
		return err
	}
	return s.lock.ForceRelease(p)
}

func (m *Manager) ForceTakeoverConfigLock(_ context.Context, id string, p contracts.Principal, ttl time.Duration) (contracts.Lease, error) {
	s, err := m.get(id)
	if err != nil {
		return contracts.Lease{}, err
	}
	return s.lock.ForceTakeover(p, ttl)
}

func (m *Manager) ApplySettings(ctx context.Context, id string, st contracts.SerialSettings, p contracts.Principal) error {
	s, err := m.get(id)
	if err != nil {
		return err
	}
	return s.applySettings(ctx, st, p)
}

func (m *Manager) SetLines(ctx context.Context, id string, l contracts.ModemLines, p contracts.Principal) error {
	s, err := m.get(id)
	if err != nil {
		return err
	}
	return s.setLines(ctx, l, p)
}

func (m *Manager) SendBreak(ctx context.Context, id string, d time.Duration, p contracts.Principal) error {
	s, err := m.get(id)
	if err != nil {
		return err
	}
	return s.sendBreak(ctx, d, p)
}

// PortState returns the current serial settings and modem lines (used by
// Serial-over-IP to report values, and by the API).
func (m *Manager) PortState(_ context.Context, id string) (contracts.SerialSettings, contracts.ModemLines, error) {
	s, err := m.get(id)
	if err != nil {
		return contracts.SerialSettings{}, contracts.ModemLines{}, err
	}
	c, err := s.controller()
	if err != nil {
		return contracts.SerialSettings{}, contracts.ModemLines{}, err
	}
	st, l := c.Settings()
	return st, l, nil
}

func (m *Manager) SetLogging(_ context.Context, id string, on bool, p contracts.Principal) error {
	s, err := m.get(id)
	if err != nil {
		return err
	}
	s.setLogging(on, p)
	return nil
}

// SetLoggingMode sets a session's logging mode: auto (log while an
// interactive client is attached), on, or off. Adapter background_logging
// still forces logging on.
func (m *Manager) SetLoggingMode(_ context.Context, id string, mode contracts.LoggingMode, p contracts.Principal) error {
	s, err := m.get(id)
	if err != nil {
		return err
	}
	return s.setLoggingMode(mode, p)
}

func (m *Manager) AddBookmark(ctx context.Context, id string, comment string, p contracts.Principal) (contracts.Bookmark, error) {
	s, err := m.get(id)
	if err != nil {
		return contracts.Bookmark{}, err
	}
	return s.addBookmark(ctx, comment, p)
}

// ListBookmarks returns bookmarks of a (live or closed) session from the store.
func (m *Manager) ListBookmarks(ctx context.Context, id string) ([]contracts.Bookmark, error) {
	return m.cfg.Store.ListBookmarks(ctx, id)
}

// SessionRecord returns persisted metadata for a live or closed session.
func (m *Manager) SessionRecord(ctx context.Context, id string) (store.SessionRecord, error) {
	if s, err := m.get(id); err == nil {
		return s.record(nil), nil
	}
	return m.cfg.Store.GetSession(ctx, id)
}

// Shutdown stops all sessions for a broker restart: pumps stop, logs are
// flushed and closed, agent cursors persisted. Serial ports stay open in the
// agent (so a restarted broker resumes them); shells and network sessions are
// closed. Idempotent.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, s := range m.list() {
		wg.Add(1)
		go func(s *Session) {
			defer wg.Done()
			s.closeWith(closeOpts{reason: "broker shutdown", p: contracts.Principal{Name: "system", Source: contracts.SourceSystem},
				upstream: s.kind != contracts.KindSerial, suspend: s.kind == contracts.KindSerial})
		}(s)
	}
	wg.Wait()
	m.cancel()
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Restore re-creates the serial sessions that were open (or suspended by a
// clean shutdown) when the broker last stopped, with their old ids and a
// continuing session seq, resuming each agent stream from its persisted
// cursor (doc 10 §9.1). Other kinds cannot survive a restart (SSH/Telnet
// TCP state is in-process; shells are closed on shutdown) and are recorded
// as closed. Records whose restore fails transiently (agent unavailable)
// are kept so a later Restore call retries them. It returns the ids of
// restored sessions.
func (m *Manager) Restore(ctx context.Context) ([]string, error) {
	recs, err := m.cfg.Store.ListOpenSessions(ctx)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, rec := range recs {
		if _, err := m.get(rec.ID); err == nil {
			continue // already live
		}
		if rec.Kind != contracts.KindSerial {
			m.markClosed(ctx, rec, "broker restart")
			continue
		}
		start := rec.HeadSeq + 1
		var seed []contracts.Frame
		if rec.State != store.StateSuspended {
			// Crash: the persisted head may be stale; leave headroom so
			// session seqs never repeat (clients see an explicit gap).
			start += 1 << 20
			removeRingSnapshot(m.cfg.RingDir, rec.ID)
		} else if m.cfg.RingDir != "" {
			// Clean suspend: replay the retained ring after the restart
			// so newly attaching web terminals are not blank.
			var err error
			if seed, err = loadRingSnapshot(m.cfg.RingDir, rec.ID, m.cfg.RingBytes); err != nil {
				m.log.Warn("ring snapshot unreadable", "session", rec.ID, "err", err)
			}
		}
		mode := rec.TXMode
		if mode == contracts.TXExclusive { // ownership is not kept across restarts
			mode = contracts.TXShared
		}
		sess, err := m.open(ctx, contracts.OpenSessionRequest{Kind: rec.Kind, Target: rec.Target, Title: rec.Title,
			Principal: contracts.Principal{Name: "system", Source: contracts.SourceSystem}},
			&restoreOpts{id: rec.ID, startSeq: start, created: rec.CreatedAt, mode: mode, seed: seed})
		if err != nil {
			m.log.Warn("session not restored", "session", rec.ID, "target", rec.Target, "err", err)
			if isCode(err, contracts.ErrUnavailable) || isCode(err, contracts.ErrResourceLimit) {
				continue // agent not reachable yet: keep the record and retry later
			}
			m.markClosed(ctx, rec, "restore failed: "+err.Error())
			continue
		}
		if sess.ID != rec.ID { // another session for the adapter was already open
			m.markClosed(ctx, rec, "superseded by "+sess.ID)
			continue
		}
		removeRingSnapshot(m.cfg.RingDir, rec.ID)
		ids = append(ids, sess.ID)
	}
	return ids, nil
}

func (m *Manager) markClosed(ctx context.Context, rec store.SessionRecord, reason string) {
	now := m.cfg.Now()
	rec.ClosedAt, rec.State = &now, contracts.SessionClosed
	removeRingSnapshot(m.cfg.RingDir, rec.ID)
	if err := m.cfg.Store.SaveSession(ctx, rec); err != nil {
		m.log.Warn("cannot record session close", "session", rec.ID, "err", err)
	}
	m.emitAudit(contracts.Event{Category: "audit", Type: "session.closed", SessionID: rec.ID, Source: contracts.SourceSystem,
		Message: reason, Data: map[string]any{"by": "system"}})
}

// EnsureSerial makes sure a serial session exists for adapterID (opened
// by the system principal) and returns it. Used for background logging and
// Serial-over-IP, which need a session without any client (§79).
func (m *Manager) EnsureSerial(ctx context.Context, adapterID string) (contracts.Session, error) {
	return m.OpenSession(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapterID,
		Principal: contracts.Principal{Name: "system", Source: contracts.SourceSystem}})
}

// SerialSessionFor returns the id of the live serial session of adapterID.
func (m *Manager) SerialSessionFor(adapterID string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.byAdapter[adapterID]; ok {
		return s.id, true
	}
	return "", false
}

// UpdateAdapter refreshes the adapter configuration of a live serial
// session (e.g. background_logging toggled in the app) and re-evaluates
// its logging policy.
func (m *Manager) UpdateAdapter(a AdapterInfo) {
	m.mu.Lock()
	s := m.byAdapter[a.ID]
	m.mu.Unlock()
	if s == nil {
		return
	}
	s.mu.Lock()
	s.adapter.BackgroundLogging = a.BackgroundLogging
	if a.Name != "" {
		s.adapter.Name = a.Name
	}
	s.mu.Unlock()
	s.updateLogging()
}

// errorf helpers
func isCode(err error, c contracts.ErrorCode) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) && ce.Code == c
}
