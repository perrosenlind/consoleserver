package workflowapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/app/workflow/clock"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// RunStore is a write-coalescing workflow.RunStore on table workflow_runs
// (SD-card wear, docs/15). Columns: name = workflow id, enabled = 1 while
// the run is unfinished, created_at = run creation time.
//
//   - The first save of a run and every terminal state are written
//     synchronously.
//   - Other updates are kept (as JSON snapshots) in a bounded dirty map and
//     flushed at most once per FlushInterval per run; if the map exceeds
//     MaxDirtyRuns everything is flushed synchronously.
//   - Reads see dirty state first, then the database.
//   - Finished runs beyond MaxRuns are pruned oldest first.
//   - Close flushes everything; later saves are written through.
type RunStore struct {
	d        *db.DB
	t        docTable
	clk      clock.Clock
	interval time.Duration
	maxRuns  int
	maxDirty int
	maxBytes int
	log      *slog.Logger

	writeMu sync.Mutex // serializes DB writes (lock order: writeMu → mu)

	mu     sync.Mutex
	dirty  map[string]*dirtyRun
	active map[string]bool // rows that exist and are unfinished
	count  int             // rows in the table (approximate between prunes)
	timer  clock.Timer
	closed bool
	seq    uint64
}

type dirtyRun struct {
	data    []byte
	wf      string
	created time.Time
	ver     uint64
}

var _ workflow.RunStore = (*RunStore)(nil)

func newRunStore(ctx context.Context, d *db.DB, o StoreOptions) (*RunStore, error) {
	t, err := newDocTable(d, db.TableWorkflowRuns)
	if err != nil {
		return nil, err
	}
	s := &RunStore{d: d, t: t, clk: o.Clock, interval: o.FlushInterval, maxRuns: o.MaxRuns,
		maxDirty: o.MaxDirtyRuns, maxBytes: o.MaxRunBytes, log: o.Logger,
		dirty: map[string]*dirtyRun{}, active: map[string]bool{}}
	if s.count, err = t.count(ctx); err != nil {
		return nil, err
	}
	rows, err := d.QueryContext(ctx, "SELECT id FROM "+t.table+" WHERE enabled = 1")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		s.active[id] = true
	}
	return s, rows.Err()
}

func validRunID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// encode marshals r, dropping step outputs when it exceeds maxBytes.
func (s *RunStore) encode(r *workflow.Run) ([]byte, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if len(b) <= s.maxBytes {
		return b, nil
	}
	c := r.Clone()
	for _, st := range c.Steps {
		if st != nil && st.Outputs != nil {
			st.Outputs = map[string]any{"truncated": true}
		}
	}
	return json.Marshal(c)
}

// SaveRun implements workflow.RunStore.
func (s *RunStore) SaveRun(ctx context.Context, r *workflow.Run) error {
	if r == nil || !validRunID(r.ID) {
		return contracts.Errf(contracts.ErrInvalid, "bad run id")
	}
	b, err := s.encode(r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	direct := s.closed || r.Status.Terminal() || !s.active[r.ID]
	if !direct {
		s.seq++
		s.dirty[r.ID] = &dirtyRun{data: b, wf: r.WorkflowID, created: r.CreatedAt, ver: s.seq}
		over := len(s.dirty) > s.maxDirty
		if !over && s.timer == nil {
			s.timer = s.clk.AfterFunc(s.interval, s.onTimer)
		}
		s.mu.Unlock()
		if over {
			return s.Flush(ctx)
		}
		return nil
	}
	s.mu.Unlock()

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	delete(s.dirty, r.ID) // this snapshot supersedes any pending one
	_, existed := s.active[r.ID]
	s.mu.Unlock()
	terminal := r.Status.Terminal()
	if err := s.t.upsert(ctx, r.ID, r.WorkflowID, b, !terminal, r.CreatedAt); err != nil {
		return err
	}
	s.mu.Lock()
	if terminal {
		delete(s.active, r.ID)
	} else {
		s.active[r.ID] = true
	}
	if !existed {
		s.count++ // may overcount re-saved terminal runs; corrected on prune
	}
	prune := s.count > s.maxRuns
	s.mu.Unlock()
	if prune {
		s.pruneLocked(ctx)
	}
	return nil
}

func (s *RunStore) onTimer() {
	s.mu.Lock()
	s.timer = nil
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return
	}
	if err := s.Flush(context.Background()); err != nil {
		s.log.Warn("workflow run flush failed", "err", err)
	}
	s.mu.Lock()
	if len(s.dirty) > 0 && s.timer == nil && !s.closed {
		s.timer = s.clk.AfterFunc(s.interval, s.onTimer)
	}
	s.mu.Unlock()
}

// Flush writes every pending run update now.
func (s *RunStore) Flush(ctx context.Context) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	snap := make(map[string]*dirtyRun, len(s.dirty))
	for id, d := range s.dirty {
		snap[id] = d
	}
	s.mu.Unlock()
	var errs []error
	for id, d := range snap {
		if err := s.t.upsert(ctx, id, d.wf, d.data, true, d.created); err != nil {
			errs = append(errs, fmt.Errorf("run %s: %w", id, err))
			continue
		}
		s.mu.Lock()
		if cur := s.dirty[id]; cur != nil && cur.ver == d.ver {
			delete(s.dirty, id)
		}
		s.mu.Unlock()
	}
	return errors.Join(errs...)
}

// pruneLocked deletes the oldest finished runs beyond maxRuns. writeMu must
// be held.
func (s *RunStore) pruneLocked(ctx context.Context) {
	n, err := s.t.count(ctx)
	if err != nil {
		s.log.Warn("workflow run count failed", "err", err)
		return
	}
	if excess := n - s.maxRuns; excess > 0 {
		_, err = s.d.ExecContext(ctx, s.d.Rebind("DELETE FROM "+s.t.table+" WHERE id IN (SELECT id FROM "+s.t.table+
			" WHERE enabled = 0 ORDER BY created_at ASC, id ASC LIMIT ?)"), excess)
		if err != nil {
			s.log.Warn("workflow run prune failed", "err", err)
		}
		if n, err = s.t.count(ctx); err != nil {
			return
		}
	}
	s.mu.Lock()
	s.count = n
	s.mu.Unlock()
}

// GetRun implements workflow.RunStore.
func (s *RunStore) GetRun(ctx context.Context, id string) (*workflow.Run, error) {
	s.mu.Lock()
	d := s.dirty[id]
	s.mu.Unlock()
	if d != nil {
		return decodeRun(d.data)
	}
	if !validRunID(id) {
		return nil, contracts.Errf(contracts.ErrNotFound, fmt.Sprintf("run %q not found", id))
	}
	doc, err := s.t.repo.Get(ctx, id)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, contracts.Errf(contracts.ErrNotFound, fmt.Sprintf("run %q not found", id))
		}
		return nil, err
	}
	return decodeRun(doc.Body)
}

func decodeRun(b []byte) (*workflow.Run, error) {
	var r workflow.Run
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("decode run: %w", err)
	}
	return &r, nil
}

// ListRuns implements workflow.RunStore: newest first, bounded by f.Limit
// (default 100, max MaxRuns).
func (s *RunStore) ListRuns(ctx context.Context, f workflow.RunFilter) ([]*workflow.Run, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	limit = min(limit, max(s.maxRuns, workflow.DefaultMaxRuns))
	q := "SELECT id, body FROM " + s.t.table + " WHERE 1 = 1"
	var args []any
	if f.WorkflowID != "" {
		q += " AND name = ?"
		args = append(args, f.WorkflowID)
	}
	if f.Unfinished {
		q += " AND enabled = 1"
	}
	q += " ORDER BY created_at DESC, id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.d.QueryContext(ctx, s.d.Rebind(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type raw struct {
		id   string
		body []byte
	}
	var list []raw
	for rows.Next() {
		var id, body string
		if err := rows.Scan(&id, &body); err != nil {
			return nil, err
		}
		list = append(list, raw{id, []byte(body)})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	for i := range list {
		if d := s.dirty[list[i].id]; d != nil {
			list[i].body = d.data
		}
	}
	s.mu.Unlock()
	out := make([]*workflow.Run, 0, len(list))
	for _, it := range list {
		r, err := decodeRun(it.body)
		if err != nil {
			s.log.Warn("skip corrupt workflow run", "run_id", it.id, "err", err)
			continue
		}
		if f.Unfinished && r.Status.Terminal() {
			continue
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	return out, nil
}

// Pending returns the number of coalesced updates not yet written.
func (s *RunStore) Pending() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.dirty)
}

// Close flushes all pending updates; later saves are written through.
func (s *RunStore) Close(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.mu.Unlock()
	return s.Flush(ctx)
}

// runPageBatch is the number of rows decoded per query by ListSummaries.
const runPageBatch = 50

// RunPage is a keyset page of run summaries (newest first).
type RunPage struct {
	Items []RunSummary
	More  bool
}

// ListSummaries pages runs newest first after the keyset position
// (afterCreated, afterID) — afterID empty for the first page — keeping only
// runs accepted by keep (nil = all). Only summaries are retained and at
// most MaxRuns rows are scanned, so memory stays bounded by one batch of
// run bodies.
func (s *RunStore) ListSummaries(ctx context.Context, workflowID string, unfinished bool, keep func(*workflow.Run) bool,
	afterCreated time.Time, afterID string, limit int) (RunPage, error) {
	limit = min(max(limit, 1), max(s.maxRuns, workflow.DefaultMaxRuns))
	curT, curID := db.EncodeTime(afterCreated), afterID
	page := RunPage{Items: []RunSummary{}}
	type row struct{ id, body, created string }
	for scanned := 0; scanned <= s.maxRuns; {
		q := "SELECT id, body, created_at FROM " + s.t.table + " WHERE 1 = 1"
		var args []any
		if workflowID != "" {
			q += " AND name = ?"
			args = append(args, workflowID)
		}
		if unfinished {
			q += " AND enabled = 1"
		}
		if curID != "" {
			q += " AND (created_at < ? OR (created_at = ? AND id < ?))"
			args = append(args, curT, curT, curID)
		}
		q += " ORDER BY created_at DESC, id DESC LIMIT ?"
		args = append(args, runPageBatch)
		rows, err := s.d.QueryContext(ctx, s.d.Rebind(q), args...)
		if err != nil {
			return page, err
		}
		var batch []row
		for rows.Next() {
			var r row
			if err = rows.Scan(&r.id, &r.body, &r.created); err != nil {
				break
			}
			batch = append(batch, r)
		}
		if err == nil {
			err = rows.Err()
		}
		rows.Close()
		if err != nil {
			return page, err
		}
		for _, r := range batch {
			scanned++
			curT, curID = r.created, r.id
			body := []byte(r.body)
			s.mu.Lock()
			if d := s.dirty[r.id]; d != nil {
				body = d.data
			}
			s.mu.Unlock()
			run, err := decodeRun(body)
			if err != nil || (keep != nil && !keep(run)) {
				continue
			}
			if len(page.Items) == limit {
				page.More = true
				return page, nil
			}
			page.Items = append(page.Items, runSummary(run))
		}
		if len(batch) < runPageBatch {
			break
		}
	}
	return page, nil
}
