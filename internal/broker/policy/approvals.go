package policy

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// Approval persistence (doc 10 §7 "Approval holds", ADR-022 §2).
//
// Approvals are kept in memory (bounded like risk.MemStore) and written
// through to the DB document table "approvals": one row per approval, row
// name = approval id, enabled = pending, body = approvalDoc. On broker start
// LoadApprovals reloads them:
//
//   - pending approvals past their expiry become expired;
//   - pending approvals of interactive sources (WEB, TCP, RFC2217) become
//     expired with decided_by "system:broker_restart" and an
//     "approval.dropped" event: the held keystroke line lived in the old
//     broker's line assembler and cannot be resumed;
//   - pending approvals of automation sources stay pending and waitable
//     (GET /broker/v1/approvals/{id}, Wait). Their held request is
//     remembered as an HMAC-SHA256 under a broker-local key ("hold"; never
//     a plain hash, which would allow offline guessing of secrets in the
//     held line), so the client stays held until the
//     decision and, once approved, the identical resend is let through
//     once (within risk.DefaultGrantTTL) without a new approval.
//
// Decided approvals are pruned beyond MaxHistory (oldest first).

// Restart reasons.
const (
	DecidedByRestart = "system:broker_restart"
	decidedByTTL     = "system:ttl"
)

// heldRequest identifies the request an automation approval holds.
type heldRequest struct {
	SessionID string           `json:"session_id"`
	Source    contracts.Source `json:"source"`
	ClientID  string           `json:"client_id"`
	DataMAC   string           `json:"data_hmac"` // HMAC-SHA256(hold key, request bytes)
}

// approvalDoc is the persisted row body.
type approvalDoc struct {
	Approval contracts.Approval `json:"approval"`
	Hold     *heldRequest       `json:"hold,omitempty"`
}

type apEntry struct {
	a        contracts.Approval
	seq      uint64
	done     chan struct{}
	docID    string // "" until persisted / memory only
	hold     *heldRequest
	restored bool // loaded from the DB: the TX filter does not know it
}

type restoredGrant struct {
	approvalID string
	expires    time.Time
}

// ApprovalStore is the broker's persistent risk.Store. Safe for concurrent use.
type ApprovalStore struct {
	repo       *db.DocRepo // nil: memory only
	ttl        time.Duration
	grantTTL   time.Duration
	maxPending int
	maxHistory int
	clock      func() time.Time
	events     risk.EventSink
	log        *slog.Logger
	holdKey    []byte

	wmu sync.Mutex // serializes DB writes (each writes the entry's latest state)

	mu      sync.Mutex
	seq     uint64
	byID    map[string]*apEntry
	pending int
	decided []string
	subs    map[uint64]func(contracts.Approval)
	subSeq  uint64
	grants  map[string]restoredGrant // hold key -> grant (restored approvals only)
}

var _ risk.Store = (*ApprovalStore)(nil)

// ApprovalStoreConfig configures NewApprovalStore.
type ApprovalStoreConfig struct {
	DB         *db.DB        // nil: memory only
	TTL        time.Duration // default risk.DefaultApprovalTTL
	GrantTTL   time.Duration // default risk.DefaultGrantTTL
	MaxPending int           // default risk.DefaultMaxPending
	MaxHistory int           // default risk.DefaultMaxHistory
	Clock      func() time.Time
	Events     risk.EventSink
	Logger     *slog.Logger
	// HoldKey keys the HMAC of held requests (persist it outside the DB to
	// keep holds across restarts). nil: a random per-process key, so
	// restored holds never match and must be re-approved (fail safe).
	HoldKey []byte
}

// NewApprovalStore returns an empty store; call Load to restore.
func NewApprovalStore(c ApprovalStoreConfig) *ApprovalStore {
	if c.TTL <= 0 {
		c.TTL = risk.DefaultApprovalTTL
	}
	if c.GrantTTL <= 0 {
		c.GrantTTL = risk.DefaultGrantTTL
	}
	if c.MaxPending <= 0 {
		c.MaxPending = risk.DefaultMaxPending
	}
	if c.MaxHistory <= 0 {
		c.MaxHistory = risk.DefaultMaxHistory
	}
	if c.Clock == nil {
		c.Clock = contracts.Now
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if len(c.HoldKey) == 0 {
		c.HoldKey = make([]byte, 32)
		_, _ = rand.Read(c.HoldKey)
	}
	s := &ApprovalStore{ttl: c.TTL, grantTTL: c.GrantTTL, maxPending: c.MaxPending, maxHistory: c.MaxHistory,
		clock: c.Clock, events: c.Events, log: c.Logger, holdKey: append([]byte(nil), c.HoldKey...),
		byID: map[string]*apEntry{}, subs: map[uint64]func(contracts.Approval){}, grants: map[string]restoredGrant{}}
	if c.DB != nil {
		s.repo = c.DB.MustDocs(db.TableApprovals)
	}
	return s
}

func newApprovalID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "apr-" + db.NewID() + "-" + hex.EncodeToString(b[:2])
}

func cloneApproval(a contracts.Approval) contracts.Approval {
	if a.Context != nil {
		c := make(map[string]any, len(a.Context))
		for k, v := range a.Context {
			c[k] = v
		}
		a.Context = c
	}
	return a
}

// interactiveApproval reports whether an approval holds an interactive
// (keystroke) line.
func interactiveApproval(a contracts.Approval) bool {
	if v, ok := a.Context["interactive"].(bool); ok {
		return v
	}
	return risk.DefaultInteractive(a.Source)
}

// --- persistence ---------------------------------------------------------

// persist writes the current state of entry id (create or update). Errors
// are returned; callers on decision paths only log them (the decision is
// effective in memory).
func (s *ApprovalStore) persist(ctx context.Context, id string) error {
	if s.repo == nil {
		return nil
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.mu.Lock()
	e, ok := s.byID[id]
	if !ok {
		s.mu.Unlock()
		return nil
	}
	body := approvalDoc{Approval: cloneApproval(e.a), Hold: e.hold}
	docID := e.docID
	s.mu.Unlock()
	pending := body.Approval.State == contracts.ApprovalPending
	if docID == "" {
		d, err := s.repo.Create(ctx, id, body, pending)
		if err != nil {
			return err
		}
		s.mu.Lock()
		if e2, ok := s.byID[id]; ok {
			e2.docID = d.ID
		}
		s.mu.Unlock()
		return nil
	}
	_, err := s.repo.Update(ctx, docID, id, body, pending)
	return err
}

func (s *ApprovalStore) persistLog(ids ...string) {
	for _, id := range ids {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := s.persist(ctx, id); err != nil {
			s.log.Warn("approval state not persisted", "approval", id, "err", err)
		}
		cancel()
	}
}

func (s *ApprovalStore) deleteDocs(docIDs []string) {
	if s.repo == nil {
		return
	}
	for _, d := range docIDs {
		if d == "" {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		s.wmu.Lock()
		if err := s.repo.Delete(ctx, d); err != nil && !db.IsNotFound(err) {
			s.log.Warn("pruning approval failed", "doc", d, "err", err)
		}
		s.wmu.Unlock()
		cancel()
	}
}

// Load restores approvals from the DB (see the comment at the top of this
// file). It returns the number of approvals kept pending.
func (s *ApprovalStore) Load(ctx context.Context) (int, error) {
	if s.repo == nil {
		return 0, nil
	}
	var docs []approvalDoc
	var docIDs []string
	cursor := ""
	for {
		page, err := s.repo.List(ctx, db.DocListOptions{ListOptions: db.ListOptions{Limit: 1000, Cursor: cursor}})
		if err != nil {
			return 0, err
		}
		for _, d := range page.Items {
			var b approvalDoc
			if err := d.Decode(&b); err != nil || b.Approval.ID == "" {
				s.log.Warn("unreadable approval row dropped", "doc", d.ID, "err", err)
				_ = s.repo.Delete(ctx, d.ID)
				continue
			}
			docs = append(docs, b)
			docIDs = append(docIDs, d.ID)
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	idx := make([]int, len(docs))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(i, j int) bool { return docs[idx[i]].Approval.CreatedAt.Before(docs[idx[j]].Approval.CreatedAt) })

	now := s.clock()
	var changed, dropped, expired []string
	s.mu.Lock()
	for _, i := range idx {
		b := docs[i]
		a := b.Approval
		if _, dup := s.byID[a.ID]; dup {
			continue
		}
		s.seq++
		e := &apEntry{a: a, seq: s.seq, done: make(chan struct{}), docID: docIDs[i], hold: b.Hold, restored: true}
		s.byID[a.ID] = e
		if a.State != contracts.ApprovalPending {
			close(e.done)
			s.decided = append(s.decided, a.ID)
			continue
		}
		switch {
		case !now.Before(a.ExpiresAt):
			e.a.State, e.a.DecidedBy = contracts.ApprovalExpired, decidedByTTL
			close(e.done)
			s.decided = append(s.decided, a.ID)
			changed, expired = append(changed, a.ID), append(expired, a.ID)
		case interactiveApproval(a):
			e.a.State, e.a.DecidedBy = contracts.ApprovalExpired, DecidedByRestart
			close(e.done)
			s.decided = append(s.decided, a.ID)
			changed, dropped = append(changed, a.ID), append(dropped, a.ID)
		default:
			s.pending++
		}
	}
	prune := s.pruneLocked()
	kept := s.pending
	droppedA := s.snapshotLocked(dropped)
	expiredA := s.snapshotLocked(expired)
	s.mu.Unlock()
	s.persistLog(changed...)
	s.deleteDocs(prune)
	for _, a := range droppedA {
		s.emit(a, "approval.dropped", "warning", map[string]any{"reason": "broker_restart",
			"message": "interactive approval hold dropped by a broker restart; the line must be re-entered"})
	}
	s.notify(append(droppedA, expiredA...), false)
	for _, a := range expiredA {
		s.emit(a, "approval.expired", "warning", nil)
	}
	if kept > 0 || len(droppedA) > 0 {
		s.log.Info("approvals restored", "pending", kept, "dropped_interactive", len(droppedA), "expired", len(expiredA))
	}
	return kept, nil
}

func (s *ApprovalStore) snapshotLocked(ids []string) []contracts.Approval {
	out := make([]contracts.Approval, 0, len(ids))
	for _, id := range ids {
		if e, ok := s.byID[id]; ok {
			out = append(out, cloneApproval(e.a))
		}
	}
	return out
}

// pruneLocked drops the oldest decided approvals beyond maxHistory and
// returns their doc ids for deletion.
func (s *ApprovalStore) pruneLocked() []string {
	var docs []string
	for len(s.decided) > s.maxHistory {
		id := s.decided[0]
		s.decided = s.decided[1:]
		if e, ok := s.byID[id]; ok {
			docs = append(docs, e.docID)
			delete(s.byID, id)
		}
	}
	return docs
}

// --- risk.Store ----------------------------------------------------------

// Create implements risk.Store. The approval is persisted before it is
// visible; a DB failure fails the create (the request stays refused).
func (s *ApprovalStore) Create(ctx context.Context, a contracts.Approval) (contracts.Approval, error) {
	if err := ctx.Err(); err != nil {
		return contracts.Approval{}, err
	}
	s.ExpireDue(ctx) //nolint:errcheck // never fails
	now := s.clock()
	s.mu.Lock()
	if s.pending >= s.maxPending {
		s.mu.Unlock()
		return contracts.Approval{}, contracts.Errf(contracts.ErrResourceLimit, "approval queue full")
	}
	a = cloneApproval(a)
	a.ID = newApprovalID()
	a.CreatedAt = now
	a.State = contracts.ApprovalPending
	a.DecidedBy = ""
	if a.ExpiresAt.IsZero() || !a.ExpiresAt.After(now) {
		a.ExpiresAt = now.Add(s.ttl)
	}
	s.seq++
	s.byID[a.ID] = &apEntry{a: a, seq: s.seq, done: make(chan struct{})}
	s.pending++
	s.mu.Unlock()
	if err := s.persist(ctx, a.ID); err != nil {
		s.mu.Lock()
		if e, ok := s.byID[a.ID]; ok && e.a.State == contracts.ApprovalPending {
			delete(s.byID, a.ID)
			s.pending--
		}
		s.mu.Unlock()
		return contracts.Approval{}, contracts.Errf(contracts.ErrUnavailable, "approval not persisted: "+err.Error())
	}
	s.emit(a, "approval.created", "notice", nil)
	return cloneApproval(a), nil
}

// Get implements risk.Store.
func (s *ApprovalStore) Get(ctx context.Context, id string) (contracts.Approval, error) {
	s.ExpireDue(ctx) //nolint:errcheck
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.byID[id]
	if !ok {
		return contracts.Approval{}, contracts.Errf(contracts.ErrNotFound, "approval "+id+" not found")
	}
	return cloneApproval(e.a), nil
}

// List implements risk.Store (creation order).
func (s *ApprovalStore) List(ctx context.Context, f risk.ListFilter) ([]contracts.Approval, error) {
	s.ExpireDue(ctx) //nolint:errcheck
	s.mu.Lock()
	defer s.mu.Unlock()
	es := make([]*apEntry, 0, len(s.byID))
	for _, e := range s.byID {
		if (f.State == "" || e.a.State == f.State) && (f.SessionID == "" || e.a.SessionID == f.SessionID) &&
			(f.Source == "" || e.a.Source == f.Source) {
			es = append(es, e)
		}
	}
	sort.Slice(es, func(i, j int) bool { return es[i].seq < es[j].seq })
	if f.Limit > 0 && len(es) > f.Limit {
		es = es[:f.Limit]
	}
	out := make([]contracts.Approval, len(es))
	for i, e := range es {
		out[i] = cloneApproval(e.a)
	}
	return out, nil
}

// Approve implements risk.Store.
func (s *ApprovalStore) Approve(ctx context.Context, id, by string) (contracts.Approval, error) {
	return s.decide(ctx, id, contracts.ApprovalApproved, by)
}

// Deny implements risk.Store.
func (s *ApprovalStore) Deny(ctx context.Context, id, by string) (contracts.Approval, error) {
	return s.decide(ctx, id, contracts.ApprovalDenied, by)
}

func (s *ApprovalStore) decide(ctx context.Context, id string, st contracts.ApprovalState, by string) (contracts.Approval, error) {
	s.ExpireDue(ctx) //nolint:errcheck
	s.mu.Lock()
	e, ok := s.byID[id]
	if !ok {
		s.mu.Unlock()
		return contracts.Approval{}, contracts.Errf(contracts.ErrNotFound, "approval "+id+" not found")
	}
	if e.a.State != contracts.ApprovalPending {
		a := cloneApproval(e.a)
		s.mu.Unlock()
		err := contracts.Errf(contracts.ErrConflict, "approval "+id+" is "+string(a.State))
		err.Details = map[string]any{"state": string(a.State)}
		return a, err
	}
	s.finishLocked(e, st, by)
	a := cloneApproval(e.a)
	prune := s.pruneLocked()
	s.mu.Unlock()
	s.persistLog(id)
	s.deleteDocs(prune)
	s.notify([]contracts.Approval{a}, true)
	return a, nil
}

// finishLocked moves e out of pending; an approved restored hold becomes a
// one-shot grant for its identical resend.
func (s *ApprovalStore) finishLocked(e *apEntry, st contracts.ApprovalState, by string) {
	e.a.State, e.a.DecidedBy = st, by
	s.pending--
	close(e.done)
	s.decided = append(s.decided, e.a.ID)
	if e.restored && e.hold != nil && st == contracts.ApprovalApproved {
		if len(s.grants) >= maxRestoredGrants {
			for k := range s.grants { // drop an arbitrary one; bounded
				delete(s.grants, k)
				break
			}
		}
		s.grants[holdKey(*e.hold)] = restoredGrant{approvalID: e.a.ID, expires: s.clock().Add(s.grantTTL)}
	}
}

const maxRestoredGrants = 256

// ExpireDue implements risk.Store.
func (s *ApprovalStore) ExpireDue(context.Context) ([]contracts.Approval, error) {
	now := s.clock()
	s.mu.Lock()
	if s.pending == 0 {
		s.mu.Unlock()
		return nil, nil
	}
	var due []*apEntry
	for _, e := range s.byID {
		if e.a.State == contracts.ApprovalPending && !now.Before(e.a.ExpiresAt) {
			due = append(due, e)
		}
	}
	sort.Slice(due, func(i, j int) bool { return due[i].seq < due[j].seq })
	out := make([]contracts.Approval, 0, len(due))
	ids := make([]string, 0, len(due))
	for _, e := range due {
		s.finishLocked(e, contracts.ApprovalExpired, decidedByTTL)
		out = append(out, cloneApproval(e.a))
		ids = append(ids, e.a.ID)
	}
	prune := s.pruneLocked()
	s.mu.Unlock()
	s.persistLog(ids...)
	s.deleteDocs(prune)
	s.notify(out, true)
	return out, nil
}

// Wait implements risk.Store.
func (s *ApprovalStore) Wait(ctx context.Context, id string) (contracts.Approval, error) {
	s.ExpireDue(ctx) //nolint:errcheck
	s.mu.Lock()
	e, ok := s.byID[id]
	s.mu.Unlock()
	if !ok {
		return contracts.Approval{}, contracts.Errf(contracts.ErrNotFound, "approval "+id+" not found")
	}
	select {
	case <-e.done:
		s.mu.Lock()
		defer s.mu.Unlock()
		return cloneApproval(e.a), nil
	case <-ctx.Done():
		return contracts.Approval{}, ctx.Err()
	}
}

// Run expires due approvals every interval until ctx ends.
func (s *ApprovalStore) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = s.ExpireDue(ctx)
		}
	}
}

// Subscribe implements risk.Store.
func (s *ApprovalStore) Subscribe(fn func(contracts.Approval)) func() {
	s.mu.Lock()
	s.subSeq++
	id := s.subSeq
	s.subs[id] = fn
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.subs, id)
		s.mu.Unlock()
	}
}

func (s *ApprovalStore) notify(as []contracts.Approval, events bool) {
	if len(as) == 0 {
		return
	}
	s.mu.Lock()
	ids := make([]uint64, 0, len(s.subs))
	for id := range s.subs {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	fns := make([]func(contracts.Approval), len(ids))
	for i, id := range ids {
		fns[i] = s.subs[id]
	}
	s.mu.Unlock()
	for _, a := range as {
		if events {
			sev := "notice"
			if a.State != contracts.ApprovalApproved {
				sev = "warning"
			}
			s.emit(a, "approval."+string(a.State), sev, nil)
		}
		for _, fn := range fns {
			fn(cloneApproval(a))
		}
	}
}

func (s *ApprovalStore) emit(a contracts.Approval, typ, sev string, extra map[string]any) {
	if s.events == nil {
		return
	}
	data := map[string]any{"approval_id": a.ID, "rule_id": a.RuleID, "decided_by": a.DecidedBy}
	for k, v := range extra {
		data[k] = v
	}
	s.events.Emit(contracts.Event{
		ID: a.ID + ":" + typ, TS: s.clock(), Severity: sev, Category: "risk", Type: typ,
		Message:   fmt.Sprintf("approval %s %s: %s (rule %s)", a.ID, a.State, a.Action, a.RuleID),
		SessionID: a.SessionID, DeviceID: a.DeviceID, Source: a.Source, Data: data,
	})
}

// --- restored holds ------------------------------------------------------

// LoadOrCreateKey reads a 32-byte key file, creating it (0600, parent 0700)
// with random content when missing. A malformed file is an error.
func LoadOrCreateKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		if len(b) != 32 {
			return nil, fmt.Errorf("%s: want 32 bytes, got %d", path, len(b))
		}
		return b, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	b = make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return nil, err
	}
	return b, os.Rename(tmp, path)
}

func (s *ApprovalStore) dataMAC(b []byte) string {
	m := hmac.New(sha256.New, s.holdKey)
	m.Write(b)
	return hex.EncodeToString(m.Sum(nil))
}

func holdKey(h heldRequest) string {
	b, _ := json.Marshal(h)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// recordHold remembers which request an automation approval holds, so the
// hold survives a broker restart.
func (s *ApprovalStore) recordHold(id, sessionID string, req contracts.TXRequest) {
	h := &heldRequest{SessionID: sessionID, Source: req.Principal.Source, ClientID: req.Principal.ClientID, DataMAC: s.dataMAC(req.Data)}
	s.mu.Lock()
	e, ok := s.byID[id]
	if ok && e.hold == nil {
		e.hold = h
	}
	s.mu.Unlock()
	if ok {
		s.persistLog(id)
	}
}

// checkRestored applies holds of approvals restored from the DB, which the
// TX filter does not know: a pending hold of this (session, source, client)
// refuses the request; an approved identical request is let through once.
// ok=false: not concerned, continue with the normal filter.
func (s *ApprovalStore) checkRestored(sessionID string, req contracts.TXRequest) (approvalID string, allow, ok bool) {
	h := heldRequest{SessionID: sessionID, Source: req.Principal.Source, ClientID: req.Principal.ClientID, DataMAC: s.dataMAC(req.Data)}
	key := holdKey(h)
	now := s.clock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if g, found := s.grants[key]; found {
		delete(s.grants, key)
		if now.Before(g.expires) {
			return g.approvalID, true, true
		}
	}
	if s.pending == 0 {
		return "", false, false
	}
	for _, e := range s.byID {
		if !e.restored || e.hold == nil || e.a.State != contracts.ApprovalPending || !now.Before(e.a.ExpiresAt) {
			continue
		}
		if e.hold.SessionID == h.SessionID && e.hold.Source == h.Source && e.hold.ClientID == h.ClientID {
			return e.a.ID, false, true
		}
	}
	return "", false, false
}
