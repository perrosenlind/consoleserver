package riskapi

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// DBStore defaults.
const (
	DefaultPollInterval = time.Second
	// maxScan bounds how many rows one table scan reads.
	maxScan = 10000
	// pruneEvery is how often Run prunes decided approvals beyond MaxHistory.
	pruneEvery = 30 * time.Second
)

// StoreConfig configures a DBStore.
type StoreConfig struct {
	TTL          time.Duration    // default risk.DefaultApprovalTTL
	MaxPending   int              // default risk.DefaultMaxPending; Create beyond → resource_limit
	MaxHistory   int              // decided approvals kept (pruned by Run); default risk.DefaultMaxHistory
	PollInterval time.Duration    // Wait/Run DB poll interval; default DefaultPollInterval
	Clock        func() time.Time // default contracts.Now
	Events       risk.EventSink   // optional audit sink
	Logger       *slog.Logger
}

// DBStore is a risk.Store over the approvals document table
// (body = contracts.Approval JSON; the row's enabled column is true while the
// approval is pending). Approvals may be decided by another process sharing
// the database: Wait polls the row every PollInterval besides in-process
// notification, and Run detects foreign decisions and creations so that
// subscribers are still notified exactly once per approval.
//
// Decisions are serialized in-process; two processes deciding the same
// approval at the same instant may both succeed (last write wins).
type DBStore struct {
	cfg  StoreConfig
	repo *db.DocRepo

	mu       sync.Mutex      // serializes read-modify-write and the sets below
	notified *boundedSet     // ids whose decision was already delivered
	known    map[string]bool // pending ids seen (local creates + last scan)
	synced   bool            // first Sync only learns pre-existing approvals

	smu      sync.Mutex
	subs     map[uint64]func(contracts.Approval)
	creates  map[uint64]func(contracts.Approval)
	subSeq   uint64
	changeCh chan struct{} // closed and replaced on every change
}

// NewDBStore returns an approval store over d's approvals table.
func NewDBStore(d *db.DB, cfg StoreConfig) (*DBStore, error) {
	repo, err := d.Docs(db.TableApprovals)
	if err != nil {
		return nil, err
	}
	if cfg.TTL <= 0 {
		cfg.TTL = risk.DefaultApprovalTTL
	}
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = risk.DefaultMaxPending
	}
	if cfg.MaxHistory <= 0 {
		cfg.MaxHistory = risk.DefaultMaxHistory
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultPollInterval
	}
	if cfg.Clock == nil {
		cfg.Clock = contracts.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &DBStore{
		cfg: cfg, repo: repo,
		notified: newBoundedSet(cfg.MaxHistory + cfg.MaxPending),
		known:    map[string]bool{},
		subs:     map[uint64]func(contracts.Approval){},
		creates:  map[uint64]func(contracts.Approval){},
		changeCh: make(chan struct{}),
	}, nil
}

func docApproval(d db.Doc) (contracts.Approval, error) {
	var a contracts.Approval
	if err := d.Decode(&a); err != nil {
		return a, fmt.Errorf("riskapi: approval %s: %w", d.ID, err)
	}
	a.ID = d.ID
	return a, nil
}

func approvalName(a contracts.Approval) string {
	if a.Action != "" {
		return a.Action
	}
	return "approval"
}

// scan returns approvals in creation order (pending only when pendingOnly).
func (s *DBStore) scan(ctx context.Context, pendingOnly bool) ([]contracts.Approval, error) {
	var out []contracts.Approval
	cursor := ""
	for len(out) < maxScan {
		p, err := s.repo.List(ctx, db.DocListOptions{ListOptions: db.ListOptions{Cursor: cursor, Limit: 1000}, EnabledOnly: pendingOnly})
		if err != nil {
			return nil, err
		}
		for _, d := range p.Items {
			a, err := docApproval(d)
			if err != nil {
				s.cfg.Logger.Warn("riskapi: skipping undecodable approval", "id", d.ID, "err", err)
				continue
			}
			out = append(out, a)
		}
		if p.NextCursor == "" {
			break
		}
		cursor = p.NextCursor
	}
	return out, nil
}

// Create implements risk.Store.
func (s *DBStore) Create(ctx context.Context, a contracts.Approval) (contracts.Approval, error) {
	if err := ctx.Err(); err != nil {
		return contracts.Approval{}, err
	}
	now := s.cfg.Clock()
	s.mu.Lock()
	expired, err := s.expireLocked(ctx, now)
	if err != nil {
		s.mu.Unlock()
		return contracts.Approval{}, err
	}
	pending, err := s.scan(ctx, true)
	if err != nil {
		s.mu.Unlock()
		return contracts.Approval{}, err
	}
	if len(pending) >= s.cfg.MaxPending {
		s.mu.Unlock()
		s.notify(expired)
		return contracts.Approval{}, contracts.Errf(contracts.ErrResourceLimit, "approval queue full")
	}
	a = copyApproval(a)
	a.ID, a.CreatedAt, a.State, a.DecidedBy = "", now, contracts.ApprovalPending, ""
	if a.ExpiresAt.IsZero() || !a.ExpiresAt.After(now) {
		a.ExpiresAt = now.Add(s.cfg.TTL)
	}
	d, err := s.repo.Create(ctx, approvalName(a), a, true)
	if err == nil {
		a.ID = d.ID
		_, err = s.repo.Update(ctx, d.ID, approvalName(a), a, true)
	}
	if err != nil {
		s.mu.Unlock()
		s.notify(expired)
		return contracts.Approval{}, err
	}
	s.known[a.ID] = true
	s.mu.Unlock()
	s.notify(expired)
	s.emit(a, "approval.created", "notice")
	s.fireCreated(a)
	return copyApproval(a), nil
}

// Get implements risk.Store.
func (s *DBStore) Get(ctx context.Context, id string) (contracts.Approval, error) {
	if _, err := s.ExpireDue(ctx); err != nil {
		return contracts.Approval{}, err
	}
	return s.get(ctx, id)
}

func (s *DBStore) get(ctx context.Context, id string) (contracts.Approval, error) {
	d, err := s.repo.Get(ctx, id)
	if err != nil {
		if db.IsNotFound(err) {
			return contracts.Approval{}, contracts.Errf(contracts.ErrNotFound, "approval "+id+" not found")
		}
		return contracts.Approval{}, err
	}
	return docApproval(d)
}

// List implements risk.Store (creation order).
func (s *DBStore) List(ctx context.Context, f risk.ListFilter) ([]contracts.Approval, error) {
	if _, err := s.ExpireDue(ctx); err != nil {
		return nil, err
	}
	all, err := s.scan(ctx, f.State == contracts.ApprovalPending)
	if err != nil {
		return nil, err
	}
	out := make([]contracts.Approval, 0, len(all))
	for _, a := range all {
		if f.State != "" && a.State != f.State {
			continue
		}
		if f.SessionID != "" && a.SessionID != f.SessionID {
			continue
		}
		if f.Source != "" && a.Source != f.Source {
			continue
		}
		out = append(out, a)
		if f.Limit > 0 && len(out) >= f.Limit {
			break
		}
	}
	return out, nil
}

// Approve implements risk.Store.
func (s *DBStore) Approve(ctx context.Context, id, decidedBy string) (contracts.Approval, error) {
	return s.Decide(ctx, id, contracts.ApprovalApproved, decidedBy, "")
}

// Deny implements risk.Store.
func (s *DBStore) Deny(ctx context.Context, id, decidedBy string) (contracts.Approval, error) {
	return s.Decide(ctx, id, contracts.ApprovalDenied, decidedBy, "")
}

// Decide approves or denies a pending approval, recording an optional
// comment in Context["comment"]. A decided approval yields conflict with
// details.state.
func (s *DBStore) Decide(ctx context.Context, id string, st contracts.ApprovalState, decidedBy, comment string) (contracts.Approval, error) {
	if st != contracts.ApprovalApproved && st != contracts.ApprovalDenied {
		return contracts.Approval{}, contracts.Errf(contracts.ErrInvalid, "invalid decision "+string(st))
	}
	s.mu.Lock()
	expired, err := s.expireLocked(ctx, s.cfg.Clock())
	if err != nil {
		s.mu.Unlock()
		return contracts.Approval{}, err
	}
	a, err := s.get(ctx, id)
	if err != nil {
		s.mu.Unlock()
		s.notify(expired)
		return contracts.Approval{}, err
	}
	if a.State != contracts.ApprovalPending {
		s.mu.Unlock()
		s.notify(expired)
		e := contracts.Errf(contracts.ErrConflict, "approval "+id+" is "+string(a.State))
		e.Details = map[string]any{"state": string(a.State)}
		return a, e
	}
	a.State, a.DecidedBy = st, decidedBy
	if a.Context == nil {
		a.Context = map[string]any{}
	}
	a.Context[ctxDecidedAt] = s.cfg.Clock().UTC().Format(time.RFC3339Nano)
	if comment != "" {
		a.Context[ctxComment] = comment
	}
	if _, err := s.repo.Update(ctx, id, approvalName(a), a, false); err != nil {
		s.mu.Unlock()
		s.notify(expired)
		return contracts.Approval{}, err
	}
	s.markLocked(id)
	s.mu.Unlock()
	s.notify(append(expired, a))
	return copyApproval(a), nil
}

func (s *DBStore) markLocked(id string) {
	s.notified.add(id)
	delete(s.known, id)
}

// expireLocked expires due pending approvals (s.mu held) and returns them.
func (s *DBStore) expireLocked(ctx context.Context, now time.Time) ([]contracts.Approval, error) {
	pending, err := s.scan(ctx, true)
	if err != nil {
		return nil, err
	}
	var out []contracts.Approval
	for _, a := range pending {
		if now.Before(a.ExpiresAt) {
			continue
		}
		a.State, a.DecidedBy = contracts.ApprovalExpired, "system:ttl"
		if _, err := s.repo.Update(ctx, a.ID, approvalName(a), a, false); err != nil {
			return out, err
		}
		if s.notified.has(a.ID) {
			continue
		}
		s.markLocked(a.ID)
		out = append(out, a)
	}
	return out, nil
}

// ExpireDue implements risk.Store.
func (s *DBStore) ExpireDue(ctx context.Context) ([]contracts.Approval, error) {
	s.mu.Lock()
	expired, err := s.expireLocked(ctx, s.cfg.Clock())
	s.mu.Unlock()
	s.notify(expired)
	return expired, err
}

// Wait implements risk.Store. It wakes on in-process changes and polls the
// row every PollInterval (decisions by other processes, expiry).
func (s *DBStore) Wait(ctx context.Context, id string) (contracts.Approval, error) {
	t := time.NewTicker(s.cfg.PollInterval)
	defer t.Stop()
	for {
		ch := s.changed()
		a, err := s.get(ctx, id)
		if err != nil {
			return contracts.Approval{}, err
		}
		if a.State != contracts.ApprovalPending {
			return a, nil
		}
		if !s.cfg.Clock().Before(a.ExpiresAt) {
			if _, err := s.ExpireDue(ctx); err != nil {
				return contracts.Approval{}, err
			}
			continue
		}
		select {
		case <-ctx.Done():
			return contracts.Approval{}, ctx.Err()
		case <-ch:
		case <-t.C:
		}
	}
}

// Subscribe implements risk.Store.
func (s *DBStore) Subscribe(fn func(contracts.Approval)) func() {
	return s.addSub(s.subs, fn)
}

// WatchCreated registers fn for every new pending approval, created in
// process or observed by Run in the database. fn must not block.
func (s *DBStore) WatchCreated(fn func(contracts.Approval)) func() {
	return s.addSub(s.creates, fn)
}

func (s *DBStore) addSub(m map[uint64]func(contracts.Approval), fn func(contracts.Approval)) func() {
	s.smu.Lock()
	s.subSeq++
	id := s.subSeq
	m[id] = fn
	s.smu.Unlock()
	return func() {
		s.smu.Lock()
		delete(m, id)
		s.smu.Unlock()
	}
}

func (s *DBStore) fns(m map[uint64]func(contracts.Approval)) []func(contracts.Approval) {
	s.smu.Lock()
	defer s.smu.Unlock()
	ids := make([]uint64, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := make([]func(contracts.Approval), len(ids))
	for i, id := range ids {
		out[i] = m[id]
	}
	return out
}

// changed returns a channel closed at the next change.
func (s *DBStore) changed() <-chan struct{} {
	s.smu.Lock()
	defer s.smu.Unlock()
	return s.changeCh
}

func (s *DBStore) bump() {
	s.smu.Lock()
	close(s.changeCh)
	s.changeCh = make(chan struct{})
	s.smu.Unlock()
}

func (s *DBStore) notify(as []contracts.Approval) {
	if len(as) == 0 {
		return
	}
	fns := s.fns(s.subs)
	for _, a := range as {
		sev := "notice"
		if a.State != contracts.ApprovalApproved {
			sev = "warning"
		}
		s.emit(a, "approval."+string(a.State), sev)
		for _, fn := range fns {
			fn(copyApproval(a))
		}
	}
	s.bump()
}

func (s *DBStore) fireCreated(a contracts.Approval) {
	for _, fn := range s.fns(s.creates) {
		fn(copyApproval(a))
	}
	s.bump()
}

func (s *DBStore) emit(a contracts.Approval, typ, sev string) {
	if s.cfg.Events == nil {
		return
	}
	s.cfg.Events.Emit(contracts.Event{
		ID: a.ID + ":" + string(a.State), TS: s.cfg.Clock(), Severity: sev, Category: "risk", Type: typ,
		Message:   fmt.Sprintf("approval %s %s: %s (rule %s)", a.ID, a.State, a.Action, a.RuleID),
		SessionID: a.SessionID, DeviceID: a.DeviceID, Source: a.Source,
		Data: map[string]any{"approval_id": a.ID, "rule_id": a.RuleID, "decided_by": a.DecidedBy},
	})
}

// Sync expires due approvals and reconciles with the database: approvals
// that left pending through another process are delivered to subscribers,
// and pending approvals created by another process to WatchCreated.
func (s *DBStore) Sync(ctx context.Context) error {
	s.mu.Lock()
	expired, err := s.expireLocked(ctx, s.cfg.Clock())
	if err != nil {
		s.mu.Unlock()
		s.notify(expired)
		return err
	}
	pending, err := s.scan(ctx, true)
	if err != nil {
		s.mu.Unlock()
		s.notify(expired)
		return err
	}
	now := make(map[string]bool, len(pending))
	var created []contracts.Approval
	for _, a := range pending {
		now[a.ID] = true
		if !s.known[a.ID] {
			created = append(created, a)
		}
	}
	if !s.synced {
		created, s.synced = nil, true // pre-existing, not new
	}
	var gone []string
	for id := range s.known {
		if !now[id] && !s.notified.has(id) {
			gone = append(gone, id)
		}
	}
	for _, id := range gone {
		s.notified.add(id)
	}
	s.known = now
	s.mu.Unlock()
	s.notify(expired)
	for _, a := range created {
		s.fireCreated(a)
	}
	var decided []contracts.Approval
	for _, id := range gone {
		a, err := s.get(ctx, id)
		if err != nil {
			continue // deleted elsewhere
		}
		decided = append(decided, a)
	}
	s.notify(decided)
	return nil
}

// Prune deletes the oldest decided approvals beyond MaxHistory.
func (s *DBStore) Prune(ctx context.Context) (int, error) {
	all, err := s.scan(ctx, false)
	if err != nil {
		return 0, err
	}
	var decided []string
	for _, a := range all {
		if a.State != contracts.ApprovalPending {
			decided = append(decided, a.ID)
		}
	}
	n := 0
	for len(decided)-n > s.cfg.MaxHistory {
		if err := s.repo.Delete(ctx, decided[n]); err != nil && !db.IsNotFound(err) {
			return n, err
		}
		n++
	}
	return n, nil
}

// Run calls Sync every PollInterval and Prune every 30 s until ctx ends.
func (s *DBStore) Run(ctx context.Context) {
	t := time.NewTicker(s.cfg.PollInterval)
	defer t.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.Sync(ctx); err != nil && ctx.Err() == nil {
				s.cfg.Logger.Warn("riskapi: approval sync failed", "err", err)
			}
			if time.Since(last) >= pruneEvery {
				last = time.Now()
				if _, err := s.Prune(ctx); err != nil && ctx.Err() == nil {
					s.cfg.Logger.Warn("riskapi: approval prune failed", "err", err)
				}
			}
		}
	}
}

func copyApproval(a contracts.Approval) contracts.Approval {
	if a.Context != nil {
		c := make(map[string]any, len(a.Context))
		for k, v := range a.Context {
			c[k] = v
		}
		a.Context = c
	}
	return a
}

// boundedSet is a FIFO-evicting string set.
type boundedSet struct {
	max   int
	m     map[string]bool
	order []string
}

func newBoundedSet(max int) *boundedSet {
	if max < 1 {
		max = 1
	}
	return &boundedSet{max: max, m: map[string]bool{}}
}

func (b *boundedSet) has(k string) bool { return b.m[k] }

func (b *boundedSet) add(k string) {
	if b.m[k] {
		return
	}
	b.m[k] = true
	b.order = append(b.order, k)
	for len(b.order) > b.max {
		delete(b.m, b.order[0])
		b.order = b.order[1:]
	}
}
