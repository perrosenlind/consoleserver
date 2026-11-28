package session

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/backend"
	"github.com/perrosenlind/consoleserver/internal/broker/lock"
	"github.com/perrosenlind/consoleserver/internal/broker/ring"
	"github.com/perrosenlind/consoleserver/internal/broker/store"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Session is one broker session. Exported methods are safe for concurrent use.
type Session struct {
	m           *Manager
	id          string
	kind        contracts.SessionKind
	target      string
	adapter     AdapterInfo
	logKey      string
	created     time.Time
	ring        *ring.Ring
	lock        *lock.Lock
	ep          backend.Endpoint
	portEP      *backend.PortEndpoint // serial/shell only
	cursorKey   string                // serial only: agent key for cursor persistence
	persisted   atomic.Pointer[store.AgentCursor]
	persistedAt atomic.Int64                  // unix ns of the last cursor write
	creds       *contracts.SessionCredentials // ssh/telnet: in memory only, zeroed on close
	suspended   bool                          // set by a broker shutdown that keeps the port open

	txq    chan *txItem
	stop   chan struct{} // closed on session close
	cancel context.CancelFunc
	pumpWG sync.WaitGroup

	appendMu sync.Mutex // orders ring append + log offer
	logMu    sync.Mutex // guards creating/closing the log sink
	logSink  atomic.Pointer[logHolder]

	mu         sync.Mutex
	state      contracts.SessionState
	title      string
	mode       contracts.TXMode
	owner      string
	cols, rows int
	logMode    contracts.LoggingMode // "" = auto
	logReason  string                // last announced effective reason
	attached   map[*attachment]struct{}
	closed     bool
	closedAt   *time.Time
	closeOnce  sync.Once
	closeDone  chan struct{}
}

type logHolder struct{ sink LogSink }

type attachment struct {
	a      contracts.Attachment
	holder string // lock holder id of the attached principal
	once   sync.Once
}

type txItem struct {
	ctx  context.Context
	req  contracts.TXRequest
	done chan error
}

func (m *Manager) newSession(req contracts.OpenSessionRequest, ep backend.Endpoint, a AdapterInfo, logKey string, ro *restoreOpts) *Session {
	title := req.Title
	if title == "" {
		title = req.Target
		if a.Name != "" {
			title = a.Name
		}
	}
	id, created, mode := newID("s_"), m.cfg.Now(), contracts.TXShared
	ringOpts := []ring.Option{ring.WithMaxSubscribers(m.cfg.MaxAttachments + 8)}
	if ro != nil {
		id, mode = ro.id, ro.mode
		if !ro.created.IsZero() {
			created = ro.created
		}
		if mode == "" {
			mode = contracts.TXShared
		}
		ringOpts = append(ringOpts, ring.WithStartSeq(ro.startSeq), ring.WithSeed(ro.seed))
	}
	s := &Session{
		m:         m,
		id:        id,
		kind:      req.Kind,
		target:    req.Target,
		adapter:   a,
		logKey:    logKey,
		created:   created,
		ring:      ring.New(m.cfg.RingBytes, ringOpts...),
		ep:        ep,
		txq:       make(chan *txItem, m.cfg.TXQueue),
		stop:      make(chan struct{}),
		state:     contracts.SessionStarting,
		title:     title,
		mode:      mode,
		cols:      req.Cols,
		rows:      req.Rows,
		attached:  map[*attachment]struct{}{},
		closeDone: make(chan struct{}),
		logReason: contracts.LogReasonOff,
	}
	s.lock = lock.New(lock.Options{DefaultTTL: m.cfg.LockTTL, Now: m.cfg.Now, OnEvent: s.onLockEvent})
	if ro != nil && m.cfg.OnRX != nil {
		replayRXTail(id, ro.seed, m.cfg.OnRX)
	}
	return s
}

// seedRXTail bounds how much of a restored ring is replayed to OnRX.
const seedRXTail = 4096

// replayRXTail feeds the last RX bytes of a restored ring to OnRX, so
// observers that track the device's current line (the risk filter's echo
// model) know what the device showed before the restart.
func replayRXTail(id string, seed []contracts.Frame, fn func(string, []byte)) {
	n, i := 0, len(seed)
	for i > 0 && n < seedRXTail {
		i--
		if seed[i].Dir == contracts.DirRX {
			n += len(seed[i].Data)
		}
	}
	for _, f := range seed[i:] {
		if f.Dir != contracts.DirRX || len(f.Data) == 0 {
			continue
		}
		d := f.Data
		if n > seedRXTail { // first frame partly beyond the bound
			cut := min(n-seedRXTail, len(d))
			d, n = d[cut:], n-cut
		}
		if len(d) > 0 {
			fn(id, d)
		}
	}
}

// ID returns the session id.
func (s *Session) ID() string { return s.id }

// Ring exposes the session ring (read-only use: Read/HeadSeq for polling).
func (s *Session) Ring() *ring.Ring { return s.ring }

func (s *Session) start() {
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.pumpWG.Add(2)
	go s.pump(ctx)
	go s.txWorker(ctx)
	s.updateLogging()
}

func (s *Session) pump(ctx context.Context) {
	defer s.pumpWG.Done()
	err := s.ep.Run(ctx, sink{s})
	if ctx.Err() != nil {
		return
	}
	// Endpoint terminated by itself (remote closed / pty exited).
	reason := "remote closed"
	if err != nil {
		reason = "upstream error: " + err.Error()
	}
	go s.close(context.Background(), reason, contracts.Principal{Name: "system", Source: contracts.SourceSystem}, true)
}

// sink adapts the session to backend.Sink.
type sink struct{ s *Session }

func (k sink) RX(ts int64, data []byte) {
	if fn := k.s.m.cfg.OnRX; fn != nil {
		fn(k.s.id, data)
	}
	if v := k.s.m.cfg.TXView; v != nil {
		v.ObserveRX(k.s.id, data)
	}
	k.s.append(contracts.Frame{TS: ts, Dir: contracts.DirRX, Data: data})
}
func (k sink) Event(ev contracts.SessionEvent) { k.s.event(ev) }
func (k sink) State(st contracts.SessionState) {
	k.s.mu.Lock()
	if !k.s.closed {
		k.s.state = st
	}
	k.s.mu.Unlock()
}

// append writes a frame into the ring and offers it to the log sink.
func (s *Session) append(f contracts.Frame) { s.appendSplit(f, &f.Data) }

// appendSplit writes f into the ring with ringData as its payload (nil
// pointer: nothing enters the ring) and offers f, with its original data,
// to the log sink. TX uses it so the ring carries the redacted view while
// the log writer redacts the raw bytes itself.
func (s *Session) appendSplit(f contracts.Frame, ringData *[]byte) {
	s.appendMu.Lock()
	defer s.appendMu.Unlock()
	if f.TS == 0 {
		f.TS = s.m.cfg.Now().UnixNano()
	}
	if ringData != nil {
		rf := f
		rf.Data = *ringData
		seq, err := s.ring.Append(rf)
		if err != nil {
			return
		}
		f.Seq = seq
	}
	if h := s.logSink.Load(); h != nil {
		if f.Data != nil {
			f.Data = append([]byte(nil), f.Data...)
		}
		h.sink.Offer(f)
	}
}

// appendTX records sent bytes: the raw copy goes to the log writer (which
// redacts it), the ring gets the TXView copy (doc 10 §7 stage 7/8).
func (s *Session) appendTX(src contracts.Source, client string, data []byte) {
	f := contracts.Frame{Dir: contracts.DirTX, Source: src, Client: client, Data: data}
	v := s.m.cfg.TXView
	if v == nil {
		s.append(f)
		return
	}
	view := v.RedactTX(s.id, src, data)
	if len(view) == 0 {
		s.appendSplit(f, nil) // partial line: nothing replayable yet
		return
	}
	s.appendSplit(f, &view)
}

func (s *Session) event(ev contracts.SessionEvent) {
	s.append(contracts.Frame{Dir: contracts.DirEvent, Event: &ev})
}

func (s *Session) info() SessionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return SessionInfo{ID: s.id, Kind: s.kind, Target: s.target, AdapterID: s.adapter.ID, TXMode: s.mode, TXOwner: s.owner}
}

// Snapshot returns the contract view of the session.
func (s *Session) Snapshot() contracts.Session {
	le := s.lock.Current()
	s.mu.Lock()
	defer s.mu.Unlock()
	cl := make([]contracts.Attachment, 0, len(s.attached))
	for a := range s.attached {
		cl = append(cl, a.a)
	}
	sort.Slice(cl, func(i, j int) bool { return cl[i].AttachedAt.Before(cl[j].AttachedAt) })
	return contracts.Session{
		ID: s.id, Kind: s.kind, Target: s.target, Title: s.title, State: s.state,
		TXMode: s.mode, TXOwner: s.owner, Logging: s.logSink.Load() != nil, Clients: cl,
		LoggingMode: s.logModeLocked(), LoggingReason: s.loggingReasonLocked(),
		ConfigLock: le, CreatedAt: s.created, Cols: s.cols, Rows: s.rows,
		HeadSeq: s.ring.HeadSeq(), LogKey: s.logKey,
	}
}

func (s *Session) record(closedAt *time.Time) store.SessionRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	if closedAt == nil {
		closedAt = s.closedAt
	}
	state := s.state
	if s.suspended {
		state, closedAt = store.StateSuspended, nil
	}
	return store.SessionRecord{ID: s.id, Kind: s.kind, Target: s.target, Title: s.title, LogKey: s.logKey,
		State: state, TXMode: s.mode, HeadSeq: s.ring.HeadSeq(), CreatedAt: s.created, ClosedAt: closedAt}
}

// persistCursorEvery persists the cursor if at least d passed since the
// last write.
func (s *Session) persistCursorEvery(d time.Duration) {
	if last := s.persistedAt.Load(); last != 0 && time.Since(time.Unix(0, last)) < d {
		return
	}
	s.persistCursor()
}

func (s *Session) persistCursor() {
	if s.portEP == nil || s.cursorKey == "" {
		return
	}
	epoch, seq := s.portEP.Cursor()
	c := store.AgentCursor{Epoch: epoch, Seq: seq}
	if seq == 0 && epoch == "" {
		return
	}
	if p := s.persisted.Load(); p != nil && *p == c {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.m.cfg.Store.SetAgentCursor(ctx, s.cursorKey, c); err == nil {
		s.persisted.Store(&c)
		s.persistedAt.Store(time.Now().UnixNano())
	}
}

// --- attachments -------------------------------------------------------------

type subscription struct {
	sub  *ring.Sub
	stop func() bool
}

func (x *subscription) Frames() <-chan contracts.Frame { return x.sub.Frames() }
func (x *subscription) Close() error {
	x.stop()
	return x.sub.Close()
}

func (s *Session) attach(ctx context.Context, p contracts.Principal, fromSeq uint64, interactive bool) (contracts.Subscription, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, contracts.Errf(contracts.ErrUnavailable, "session closed")
	}
	if len(s.attached) >= s.m.cfg.MaxAttachments {
		s.mu.Unlock()
		return nil, contracts.Errf(contracts.ErrResourceLimit, "too many clients attached")
	}
	s.mu.Unlock()
	if p.ClientID == "" {
		p.ClientID = newID("c_")
	}
	if fromSeq == 0 && interactive && p.Source == contracts.SourceWeb {
		// A (re)loaded web terminal starts with the retained ring so the
		// page is not blank; reconnects pass their last seen seq instead.
		fromSeq = contracts.SeqFromTail
	}
	sub, err := s.ring.Attach(fromSeq, s.m.cfg.SubBuffer)
	if err != nil {
		if err == ring.ErrTooManySubs {
			return nil, contracts.Errf(contracts.ErrResourceLimit, "too many subscribers")
		}
		return nil, contracts.Errf(contracts.ErrUnavailable, "session closed")
	}
	a := &attachment{a: contracts.Attachment{ClientID: p.ClientID, Source: p.Source, Remote: p.Remote, AttachedAt: s.m.cfg.Now(), Interactive: interactive}, holder: lock.HolderID(p)}
	s.mu.Lock()
	s.attached[a] = struct{}{}
	s.mu.Unlock()
	s.event(contracts.SessionEvent{Type: contracts.EvAttach, Message: principalName(p) + " attached",
		Data: map[string]any{"client_id": p.ClientID, "source": string(p.Source), "interactive": interactive}})
	if interactive {
		s.updateLogging()
	}
	sub.OnClose(func() { s.detach(a) })
	stop := context.AfterFunc(ctx, func() { sub.Close() })
	return &subscription{sub: sub, stop: stop}, nil
}

func (s *Session) detach(a *attachment) {
	a.once.Do(func() {
		s.mu.Lock()
		delete(s.attached, a)
		remaining := false
		for o := range s.attached {
			if o.holder == a.holder || o.a.ClientID == a.a.ClientID {
				remaining = true
				break
			}
		}
		closed := s.closed
		s.mu.Unlock()
		if closed {
			return
		}
		s.event(contracts.SessionEvent{Type: contracts.EvDetach, Message: a.a.ClientID + " detached",
			Data: map[string]any{"client_id": a.a.ClientID, "source": string(a.a.Source)}})
		if !remaining {
			// Clean detach of the holder's last attachment releases the lock.
			s.lock.ReleaseHolder(a.holder, "holder detached")
			if a.holder != a.a.ClientID {
				s.lock.ReleaseHolder(a.a.ClientID, "holder detached")
			}
		}
		if a.a.Interactive {
			s.updateLogging()
		}
	})
}

// --- TX ----------------------------------------------------------------------

func (s *Session) send(ctx context.Context, req contracts.TXRequest) error {
	if len(req.Data) == 0 {
		return nil
	}
	if len(req.Data) > s.m.cfg.MaxTXBytes {
		return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("input too large (max %d bytes)", s.m.cfg.MaxTXBytes))
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return contracts.Errf(contracts.ErrUnavailable, "session closed")
	}
	it := &txItem{ctx: ctx, req: req, done: make(chan error, 1)}
	select {
	case s.txq <- it:
	default:
		return contracts.Errf(contracts.ErrResourceLimit, "TX queue full")
	}
	select {
	case err := <-it.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-s.closeDone:
		return contracts.Errf(contracts.ErrUnavailable, "session closed")
	}
}

func (s *Session) txWorker(ctx context.Context) {
	defer s.pumpWG.Done()
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case it := <-s.txq:
					it.done <- contracts.Errf(contracts.ErrUnavailable, "session closed")
				default:
					return
				}
			}
		case it := <-s.txq:
			it.done <- s.processTX(it)
		}
	}
}

// modeCheck is the built-in first stage of the TX pipeline.
func modeCheck(info SessionInfo, p contracts.Principal) error {
	switch info.TXMode {
	case contracts.TXShared, "":
		return nil
	case contracts.TXReadOnly:
		if p.Source == contracts.SourceSystem {
			return nil
		}
		e := contracts.Errf(contracts.ErrTXDenied, "session is read-only")
		e.Details = map[string]any{"tx_mode": string(info.TXMode)}
		return e
	case contracts.TXExclusive:
		if p.ClientID != "" && p.ClientID == info.TXOwner {
			return nil
		}
		e := contracts.Errf(contracts.ErrTXDenied, "session TX is exclusive to "+info.TXOwner)
		e.Details = map[string]any{"tx_mode": string(info.TXMode), "owner": info.TXOwner}
		return e
	}
	return contracts.Errf(contracts.ErrTXDenied, "unknown TX mode")
}

func (s *Session) processTX(it *txItem) error {
	if err := it.ctx.Err(); err != nil {
		return err
	}
	info := s.info()
	if err := modeCheck(info, it.req.Principal); err != nil {
		return err
	}
	for _, f := range s.m.cfg.Filters {
		d, err := f.Check(it.ctx, info, it.req)
		if err != nil {
			return err
		}
		switch d.Action {
		case Allow:
			continue
		case Block:
			e := contracts.Errf(contracts.ErrRiskBlocked, orStr(d.Reason, "blocked by policy"))
			e.Details = map[string]any{"rule_id": d.RuleID}
			if !d.Audited {
				s.auditTX("tx.blocked", it.req, d)
			}
			if d.Err != nil {
				return d.Err
			}
			return e
		case NeedsApproval:
			e := contracts.Errf(contracts.ErrApprovalRequired, orStr(d.Reason, "approval required"))
			e.Details = map[string]any{"rule_id": d.RuleID, "approval_id": d.ApprovalID}
			if !d.Audited {
				s.auditTX("tx.approval_required", it.req, d)
			}
			if d.Err != nil {
				return d.Err
			}
			return e
		default:
			return contracts.Errf(contracts.ErrInternal, "unknown policy decision")
		}
	}
	if err := s.ep.Write(it.ctx, it.req.Data); err != nil {
		return err
	}
	s.appendTX(it.req.Principal.Source, it.req.Principal.ClientID, it.req.Data)
	return nil
}

func orStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (s *Session) auditTX(typ string, req contracts.TXRequest, d Decision) {
	s.m.emitAudit(contracts.Event{Category: "risk", Type: typ, Severity: "warning", SessionID: s.id, AdapterID: s.adapter.ID,
		Source: req.Principal.Source, Message: orStr(d.Reason, typ),
		Data: map[string]any{"rule_id": d.RuleID, "client_id": req.Principal.ClientID, "approval_id": d.ApprovalID}})
}

// --- modes, controls ---------------------------------------------------------

func (s *Session) setTXMode(mode contracts.TXMode, owner string, p contracts.Principal) error {
	switch mode {
	case contracts.TXShared, contracts.TXReadOnly:
		owner = ""
	case contracts.TXExclusive:
		if owner == "" {
			owner = p.ClientID
		}
		if owner == "" {
			return contracts.Errf(contracts.ErrInvalid, "exclusive mode requires an owner client id")
		}
	default:
		return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("unknown TX mode %q", mode))
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return contracts.Errf(contracts.ErrUnavailable, "session closed")
	}
	prevMode, prevOwner := s.mode, s.owner
	if prevMode == mode && prevOwner == owner {
		s.mu.Unlock()
		return nil
	}
	s.mode, s.owner = mode, owner
	s.mu.Unlock()
	data := map[string]any{"mode": string(mode), "owner": owner, "prev_mode": string(prevMode), "prev_owner": prevOwner, "by": principalName(p), "source": string(p.Source)}
	s.event(contracts.SessionEvent{Type: contracts.EvModeChanged, Message: fmt.Sprintf("TX mode %s → %s", prevMode, mode), Data: data})
	s.m.emitAudit(contracts.Event{Category: "audit", Type: "session.tx_mode_changed", SessionID: s.id, AdapterID: s.adapter.ID, Source: p.Source,
		Message: fmt.Sprintf("TX mode changed to %s", mode), Data: data})
	return nil
}

func (s *Session) onLockEvent(e lock.Event) {
	data := map[string]any{"kind": string(e.Kind), "by": principalName(e.By), "source": string(e.By.Source)}
	if e.Lease != nil {
		data["holder"] = e.Lease.Holder
		data["expires_at"] = e.Lease.ExpiresAt
		data["ttl"] = time.Duration(e.Lease.TTL).String()
	}
	if e.Prev != nil {
		data["prev_holder"] = e.Prev.Holder
	}
	if e.Reason != "" {
		data["reason"] = e.Reason
	}
	msg := "config lock " + string(e.Kind)
	s.event(contracts.SessionEvent{Type: contracts.EvLockChanged, Message: msg, Data: data})
	sev := "info"
	if e.Kind == lock.ForceReleased || e.Kind == lock.ForceTakeover {
		sev = "notice"
	}
	s.m.emitAudit(contracts.Event{TS: e.At, Category: "lock", Type: "lock." + string(e.Kind), Severity: sev, SessionID: s.id,
		AdapterID: s.adapter.ID, Source: e.By.Source, Message: msg, Data: data})
}

func validSettings(st contracts.SerialSettings) error {
	bad := func(m string) error { return contracts.Errf(contracts.ErrInvalid, "invalid serial settings: "+m) }
	if st.Baud <= 0 || st.Baud > 20_000_000 {
		return bad("baud")
	}
	if st.DataBits < 5 || st.DataBits > 8 {
		return bad("data_bits")
	}
	switch st.Parity {
	case contracts.ParityNone, contracts.ParityOdd, contracts.ParityEven, contracts.ParityMark, contracts.ParitySpace:
	default:
		return bad("parity")
	}
	if st.StopBits != 1 && st.StopBits != 1.5 && st.StopBits != 2 {
		return bad("stop_bits")
	}
	switch st.Flow {
	case contracts.FlowNone, contracts.FlowRTSCTS, contracts.FlowXONXOFF, contracts.FlowDTRDSR:
	default:
		return bad("flow")
	}
	return nil
}

func (s *Session) controller() (backend.Controller, error) {
	c, ok := s.ep.(backend.Controller)
	if !ok || s.kind != contracts.KindSerial {
		return nil, backend.Unsupported("serial settings")
	}
	return c, nil
}

func (s *Session) applySettings(ctx context.Context, st contracts.SerialSettings, p contracts.Principal) error {
	c, err := s.controller()
	if err != nil {
		return err
	}
	if err := validSettings(st); err != nil {
		return err
	}
	if err := s.lock.Check(p); err != nil {
		return err
	}
	if err := c.ApplySettings(ctx, st); err != nil {
		return err
	}
	data := map[string]any{"settings": st, "by": principalName(p), "source": string(p.Source)}
	s.event(contracts.SessionEvent{Type: contracts.EvSettings, Message: fmt.Sprintf("settings %d %d%s%v flow=%s", st.Baud, st.DataBits, string(st.Parity)[:1], st.StopBits, st.Flow), Data: data})
	s.m.emitAudit(contracts.Event{Category: "audit", Type: "session.settings_changed", SessionID: s.id, AdapterID: s.adapter.ID, Source: p.Source, Message: "serial settings changed", Data: data})
	return nil
}

func (s *Session) setLines(ctx context.Context, l contracts.ModemLines, p contracts.Principal) error {
	c, err := s.controller()
	if err != nil {
		return err
	}
	if err := s.lock.Check(p); err != nil {
		return err
	}
	if err := c.SetLines(ctx, l); err != nil {
		return err
	}
	data := map[string]any{"dtr": l.DTR, "rts": l.RTS, "by": principalName(p), "source": string(p.Source)}
	s.event(contracts.SessionEvent{Type: contracts.EvLines, Message: fmt.Sprintf("DTR=%v RTS=%v", l.DTR, l.RTS), Data: data})
	s.m.emitAudit(contracts.Event{Category: "audit", Type: "session.lines_changed", SessionID: s.id, AdapterID: s.adapter.ID, Source: p.Source, Message: "modem lines changed", Data: data})
	return nil
}

// MaxBreak bounds BREAK duration.
const MaxBreak = 5 * time.Second

func (s *Session) sendBreak(ctx context.Context, d time.Duration, p contracts.Principal) error {
	b, ok := s.ep.(backend.Breaker)
	if !ok {
		return backend.Unsupported("break")
	}
	if d <= 0 {
		d = 250 * time.Millisecond
	}
	if d > MaxBreak {
		return contracts.Errf(contracts.ErrInvalid, "break duration too long (max 5s)")
	}
	if err := b.SendBreak(ctx, d); err != nil {
		return err
	}
	data := map[string]any{"duration": d.String(), "by": principalName(p), "source": string(p.Source)}
	s.event(contracts.SessionEvent{Type: contracts.EvBreak, Message: "BREAK " + d.String(), Data: data})
	s.m.emitAudit(contracts.Event{Category: "audit", Type: "session.break", SessionID: s.id, AdapterID: s.adapter.ID, Source: p.Source, Message: "BREAK sent", Data: data})
	return nil
}

func (s *Session) resize(ctx context.Context, cols, rows int) error {
	if cols <= 0 || rows <= 0 || cols > 1000 || rows > 1000 {
		return contracts.Errf(contracts.ErrInvalid, "invalid terminal size")
	}
	s.mu.Lock()
	s.cols, s.rows = cols, rows
	s.mu.Unlock()
	return s.ep.Resize(ctx, cols, rows)
}

// --- logging -----------------------------------------------------------------

// loggingReasonLocked is the effective logging reason (s.mu held); "off"
// means not logging.
func (s *Session) loggingReasonLocked() string {
	switch {
	case s.closed:
		return contracts.LogReasonOff
	case s.adapter.BackgroundLogging:
		return contracts.LogReasonBackground
	}
	switch s.logModeLocked() {
	case contracts.LoggingOn:
		return contracts.LogReasonExplicit
	case contracts.LoggingOff:
		return contracts.LogReasonOff
	}
	for a := range s.attached {
		if a.a.Interactive {
			return contracts.LogReasonInteractive
		}
	}
	return contracts.LogReasonOff
}

func (s *Session) setLogging(on bool, p contracts.Principal) {
	mode := contracts.LoggingOff
	if on {
		mode = contracts.LoggingOn
	}
	_ = s.setLoggingMode(mode, p)
}

// setLoggingMode sets the per-session logging mode (auto, on, off).
func (s *Session) setLoggingMode(mode contracts.LoggingMode, p contracts.Principal) error {
	switch mode {
	case contracts.LoggingAuto, contracts.LoggingOn, contracts.LoggingOff:
	case "":
		mode = contracts.LoggingAuto
	default:
		return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("unknown logging mode %q (auto, on, off)", mode))
	}
	s.mu.Lock()
	prev := s.logModeLocked()
	s.logMode = mode
	s.mu.Unlock()
	s.updateLogging()
	if prev != mode {
		s.m.emitAudit(contracts.Event{Category: "audit", Type: "session.logging_changed", SessionID: s.id, AdapterID: s.adapter.ID, Source: p.Source,
			Message: fmt.Sprintf("logging mode %s → %s", prev, mode), Data: map[string]any{"mode": string(mode), "prev_mode": string(prev), "by": principalName(p)}})
	}
	return nil
}

func (s *Session) logModeLocked() contracts.LoggingMode {
	if s.logMode == "" {
		return contracts.LoggingAuto
	}
	return s.logMode
}

// loggingDecision implements the §16 policy and the per-session mode:
// adapter background_logging forces logging on; otherwise explicit on/off
// wins; auto logs while an interactive client is attached.
func (s *Session) loggingDecision() (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.loggingReasonLocked()
	return r != contracts.LogReasonOff, r
}

func (s *Session) loggingWanted() bool {
	want, _ := s.loggingDecision()
	return want
}

// announceLogging emits EvLoggingChanged when the effective reason changed.
// Called with logMu held.
func (s *Session) announceLogging(want bool, reason string) {
	s.mu.Lock()
	changed := s.logReason != reason && !s.closed
	if changed {
		s.logReason = reason
	}
	mode := s.logModeLocked()
	s.mu.Unlock()
	if changed {
		s.event(contracts.SessionEvent{Type: contracts.EvLoggingChanged, Message: "logging " + reason,
			Data: map[string]any{"logging": want, "reason": reason, "mode": string(mode)}})
	}
}

func (s *Session) updateLogging() {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	want, reason := s.loggingDecision()
	if s.m.cfg.Logs == nil {
		s.announceLogging(want, reason)
		return
	}
	cur := s.logSink.Load()
	switch {
	case want && cur == nil:
		sink, err := s.m.cfg.Logs(s.id, s.logKey, s.onLogOverflow)
		if err != nil {
			s.m.log.Warn("cannot start session log", "session", s.id, "err", err)
			return
		}
		s.logSink.Store(&logHolder{sink: sink})
		s.announceLogging(want, reason) // recorded in the new log
	case want:
		s.announceLogging(want, reason) // e.g. interactive -> explicit
	case !want && cur != nil:
		s.announceLogging(want, reason) // recorded before the log closes
		s.logSink.Store(nil)
		s.appendMu.Lock() // no Offer in flight after this
		s.appendMu.Unlock()
		if err := cur.sink.Close(); err != nil {
			s.m.log.Warn("closing session log", "session", s.id, "err", err)
		}
	}
}

// onLogOverflow is called by the log sink when it starts dropping frames.
// It must not block: the event goes into the ring asynchronously.
func (s *Session) onLogOverflow(dropped uint64) {
	go s.event(contracts.SessionEvent{Type: contracts.EvLogOverflow, Count: dropped, Message: "log writer behind; frames not logged"})
}

func (s *Session) addBookmark(ctx context.Context, comment string, p contracts.Principal) (contracts.Bookmark, error) {
	if len(comment) > 4096 {
		return contracts.Bookmark{}, contracts.Errf(contracts.ErrInvalid, "comment too long")
	}
	src := p.Source
	if src == "" {
		src = contracts.SourceSystem
	}
	b := contracts.Bookmark{ID: newID("bm_"), SessionID: s.id, AdapterID: s.adapter.ID, TS: s.m.cfg.Now(), Comment: comment, CreatedBy: src}
	if err := s.m.cfg.Store.SaveBookmark(ctx, b); err != nil {
		return contracts.Bookmark{}, contracts.Errf(contracts.ErrInternal, "saving bookmark: "+err.Error())
	}
	s.append(contracts.Frame{TS: b.TS.UnixNano(), Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvBookmark, Message: comment,
		Data: map[string]any{"bookmark_id": b.ID, "by": principalName(p)}}})
	return b, nil
}

// --- close -------------------------------------------------------------------

// closeOpts parameterises closeWith.
type closeOpts struct {
	reason   string
	p        contracts.Principal
	upstream bool // close the upstream endpoint (agent port, SSH conn)
	suspend  bool // broker shutdown: persist as suspended for Restore
}

// close ends the session. closeUpstream=false keeps the agent port open.
func (s *Session) close(ctx context.Context, reason string, p contracts.Principal, closeUpstream bool) {
	s.closeWith(closeOpts{reason: reason, p: p, upstream: closeUpstream})
	_ = ctx
}

func (s *Session) closeWith(o closeOpts) {
	reason, p, closeUpstream := o.reason, o.p, o.upstream
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.suspended = o.suspend
		now := s.m.cfg.Now()
		s.closedAt = &now
		s.mu.Unlock()
		close(s.closeDone)
		s.cancel()
		s.pumpWG.Wait()
		s.persistCursor()
		if closeUpstream {
			cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if err := s.ep.Close(cctx); err != nil {
				s.m.log.Warn("closing upstream", "session", s.id, "err", err)
			}
			cancel()
		}
		if v := s.m.cfg.TXView; v != nil {
			if tx, _ := v.Flush(s.id); len(tx) > 0 { // pending partial line, redacted
				s.ring.Append(contracts.Frame{TS: s.m.cfg.Now().UnixNano(), Dir: contracts.DirTX, Data: tx})
			}
			v.Forget(s.id)
		}
		if !o.suspend {
			// A suspended session (broker shutdown) is restored with the
			// same id and continuing seqs: its subscribers see the stream
			// end without EvClosed and reconnect with their last seq.
			s.event(contracts.SessionEvent{Type: contracts.EvClosed, Message: reason})
		}
		s.mu.Lock()
		s.state = contracts.SessionClosed
		s.mu.Unlock()
		s.logMu.Lock()
		if h := s.logSink.Swap(nil); h != nil {
			if err := h.sink.Close(); err != nil {
				s.m.log.Warn("closing session log", "session", s.id, "err", err)
			}
		}
		s.logMu.Unlock()
		s.ring.Close()
		if o.suspend && s.m.cfg.RingDir != "" {
			if err := saveRingSnapshot(s.m.cfg.RingDir, s.id, s.ring.Snapshot()); err != nil {
				s.m.log.Warn("saving ring snapshot", "session", s.id, "err", err)
			}
		}
		// Persist the final record before the session leaves the manager,
		// so SessionRecord never falls back to a stale open record.
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = s.m.cfg.Store.SaveSession(sctx, s.record(nil))
		cancel()
		s.m.remove(s)
		s.creds.Zero()
		if fn := s.m.cfg.OnClosed; fn != nil {
			fn(s.id)
		}
		typ := "session.closed"
		if o.suspend {
			typ = "session.suspended"
		}
		s.m.emitAudit(contracts.Event{Category: "audit", Type: typ, SessionID: s.id, AdapterID: s.adapter.ID, Source: p.Source,
			Message: reason, Data: map[string]any{"by": principalName(p)}})
	})
}
