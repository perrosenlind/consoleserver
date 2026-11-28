package dbstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

var (
	_ events.EventStore = (*EventStore)(nil)
	_ api.EventRepo     = (*EventStore)(nil)
)

// DefaultEventCategory is stored for events published without a category
// (the events table requires one; events.MemStore does not).
const DefaultEventCategory = "system"

// Retention defaults (docs/05 §5.4).
const (
	DefaultMaxEvents   = 200000
	DefaultEventMaxAge = 30 * 24 * time.Hour
	DefaultAuditMaxAge = 365 * 24 * time.Hour
)

// KeyEventSeq is the Settings key holding the event sequence high-water
// mark written by Prune.
const KeyEventSeq = "events.seq"

// Query scan bounds: rows are read in batches and filtered in Go; a single
// Query reads at most maxScan rows and then returns a cursor to continue.
// Variables so tests can shrink them.
var (
	scanBatch = 1000
	maxScan   = 10 * 1000
)

// id range covering events.FormatID ids ("ev_" + 16 hex digits); '`' is the
// byte after '_'.
const (
	idLo = "ev_"
	idHi = "ev`"
)

// EventStore is a DB-backed events.EventStore (and api.EventRepo).
//
// IDs are events.FormatID sequence numbers; the counter resumes from the
// highest persisted id. Publish holds one mutex across id allocation, the
// insert and fan-out, so id order equals commit order and a `since` cursor
// never skips an event committed later with a smaller id. Fan-out goes
// through an events.MemStore hub (bounded per-subscriber buffers, drop on
// overflow, never blocks). Publish does one synchronous insert, so it
// blocks for the duration of a SQLite write: keep it off the serial path.
//
// Use exactly one EventStore per database (construct it through Open): two
// instances keep separate counters and would collide on the primary key.
// Storage is bounded by EnforceRetention/RunRetention (Options.MaxEvents,
// MaxAge, AuditMaxAge).
type EventStore struct {
	d    *db.DB
	repo *db.EventRepo
	hub  *events.MemStore
	now  func() time.Time
	opts Options

	mu  sync.Mutex // guards seq; serialises publish
	seq uint64
}

// NewEventStore opens the store and recovers the sequence counter.
func NewEventStore(ctx context.Context, d *db.DB, o Options) (*EventStore, error) {
	if o.Now == nil {
		o.Now = contracts.Now
	}
	if o.MaxEvents == 0 {
		o.MaxEvents = DefaultMaxEvents
	}
	if o.MaxAge == 0 {
		o.MaxAge = DefaultEventMaxAge
	}
	if o.AuditMaxAge == 0 {
		o.AuditMaxAge = DefaultAuditMaxAge
	}
	s := &EventStore{d: d, repo: d.Events(), now: o.Now, opts: o,
		hub: events.NewMemStore(events.Options{Capacity: 1, MaxSubscribers: o.MaxSubscribers})}
	var last sql.NullString
	if err := d.QueryRowContext(ctx, d.Rebind("SELECT MAX(id) FROM events WHERE id >= ? AND id < ?"), idLo, idHi).Scan(&last); err != nil {
		return nil, err
	}
	if last.Valid {
		s.seq, _ = events.ParseID(last.String)
	}
	var mark uint64
	if err := d.Settings().Get(ctx, KeyEventSeq, &mark); err != nil && !db.IsNotFound(err) {
		return nil, err
	}
	s.seq = max(s.seq, mark)
	return s, nil
}

// Publish validates, assigns ID/TS, persists and fans out ev.
func (s *EventStore) Publish(ctx context.Context, ev contracts.Event) (contracts.Event, error) {
	return s.publish(ctx, ev, true)
}

func (s *EventStore) publish(ctx context.Context, ev contracts.Event, fanout bool) (contracts.Event, error) {
	if ev.Type == "" {
		return ev, contracts.Errf(contracts.ErrInvalid, "event type required")
	}
	if ev.Severity == "" {
		ev.Severity = "info"
	}
	if !events.ValidSeverity(ev.Severity) {
		return ev, contracts.Errf(contracts.ErrInvalid, "invalid severity "+ev.Severity)
	}
	if ev.Category == "" {
		ev.Category = DefaultEventCategory
	}
	if ev.TS.IsZero() {
		ev.TS = s.now()
	}
	ev.TS = ev.TS.UTC()
	if len(ev.Data) == 0 {
		ev.Data = nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ev.ID = events.FormatID(s.seq + 1)
	if err := s.repo.Append(ctx, &ev); err != nil {
		return contracts.Event{}, err
	}
	s.seq++
	if fanout {
		s.hub.Fanout(ev)
	}
	return ev, nil
}

// Subscribe registers a live subscription (see events.MemStore.Subscribe).
func (s *EventStore) Subscribe(f events.Filter, buffer int) (*events.Subscription, error) {
	return s.hub.Subscribe(f, buffer)
}

// Stats returns live-subscription counters (Stored/Capacity are not
// meaningful for the durable store).
func (s *EventStore) Stats() events.Stats { return s.hub.Stats() }

const eventCols = "id, ts, severity, category, type, message, session_id, adapter_id, device_id, source, data"

func scanEvent(sc interface{ Scan(...any) error }) (contracts.Event, error) {
	var (
		e                  contracts.Event
		ts, data           string
		sid, aid, did, src sql.NullString
	)
	if err := sc.Scan(&e.ID, &ts, &e.Severity, &e.Category, &e.Type, &e.Message, &sid, &aid, &did, &src, &data); err != nil {
		return e, err
	}
	e.SessionID, e.AdapterID, e.DeviceID, e.Source = sid.String, aid.String, did.String, contracts.Source(src.String)
	var err error
	if e.TS, err = db.DecodeTime(ts); err != nil {
		return e, err
	}
	if err := json.Unmarshal([]byte(data), &e.Data); err != nil {
		return e, err
	}
	if len(e.Data) == 0 {
		e.Data = nil
	}
	return e, nil
}

// Get returns one event.
func (s *EventStore) Get(ctx context.Context, id string) (contracts.Event, error) {
	if _, ok := events.ParseID(id); !ok {
		return contracts.Event{}, contracts.Errf(contracts.ErrNotFound, "event not found")
	}
	e, err := scanEvent(s.d.QueryRowContext(ctx, s.d.Rebind("SELECT "+eventCols+" FROM events WHERE id = ?"), id))
	if errors.Is(err, sql.ErrNoRows) {
		return contracts.Event{}, contracts.Errf(contracts.ErrNotFound, "event not found")
	}
	return e, err
}

// Query returns a page of matching events, mirroring events.MemStore.Query.
// Indexed predicates are pushed into SQL; the rest of the filter is applied
// in Go. When maxScan rows are read without filling the page, the page is
// returned with NextCursor at the last scanned id.
func (s *EventStore) Query(ctx context.Context, q events.Query) (contracts.Page[contracts.Event], error) {
	page := contracts.Page[contracts.Event]{Items: []contracts.Event{}}
	if q.Limit <= 0 {
		q.Limit = 100
	}
	if q.Limit > 1000 {
		q.Limit = 1000
	}
	if q.MinSeverity != "" && !events.ValidSeverity(q.MinSeverity) {
		return page, contracts.Errf(contracts.ErrInvalid, "invalid min_severity")
	}
	bound, hasBound := "", false
	for _, id := range []string{q.Since, q.Cursor} {
		if id == "" {
			continue
		}
		if _, ok := events.ParseID(id); !ok {
			return page, contracts.Errf(contracts.ErrInvalid, "invalid since/cursor")
		}
		if !hasBound || (!q.Desc && id > bound) || (q.Desc && id < bound) {
			bound = id
		}
		hasBound = true
	}
	where, args := eventWhere(q)
	order := " ORDER BY id"
	cmp := " AND id > ?"
	if q.Desc {
		order, cmp = " ORDER BY id DESC", " AND id < ?"
	}
	scanned := 0
	for scanned < maxScan {
		sq, a := where, args
		if hasBound {
			sq, a = sq+cmp, append(append([]any{}, args...), bound)
		}
		rows, err := s.d.QueryContext(ctx, s.d.Rebind("SELECT "+eventCols+" FROM events WHERE "+sq+order+" LIMIT ?"), append(a, scanBatch)...)
		if err != nil {
			return page, err
		}
		n, full, err := collect(rows, q, &page, &bound)
		if err != nil {
			return page, err
		}
		hasBound = hasBound || n > 0
		scanned += n
		if full || n < scanBatch {
			return page, nil
		}
	}
	page.NextCursor = bound // scan budget spent; more may exist
	return page, nil
}

// collect scans one batch, appending matches. It reports rows read and
// whether the page is complete (NextCursor set when more matches exist).
func collect(rows *sql.Rows, q events.Query, page *contracts.Page[contracts.Event], last *string) (int, bool, error) {
	defer rows.Close()
	n := 0
	for rows.Next() {
		ev, err := scanEvent(rows)
		if err != nil {
			return n, false, err
		}
		n++
		if !q.Filter.Match(ev) {
			*last = ev.ID
			continue
		}
		if len(page.Items) == q.Limit {
			page.NextCursor = page.Items[len(page.Items)-1].ID
			return n, true, nil
		}
		page.Items = append(page.Items, ev)
		*last = ev.ID
	}
	return n, false, rows.Err()
}

// eventWhere builds the SQL predicates that the indexes can use.
func eventWhere(q events.Query) (string, []any) {
	w := []string{"id >= ?", "id < ?"}
	args := []any{idLo, idHi}
	in := func(col string, vals []string) {
		if len(vals) == 0 {
			return
		}
		w = append(w, col+" IN ("+strings.TrimSuffix(strings.Repeat("?, ", len(vals)), ", ")+")")
		for _, v := range vals {
			args = append(args, v)
		}
	}
	in("category", q.Categories)
	var exact []string
	for _, t := range q.Types {
		if strings.HasSuffix(t, "*") {
			exact = nil // a prefix pattern: filter types in Go only
			break
		}
		exact = append(exact, t)
	}
	in("type", exact)
	if q.MinSeverity != "" {
		var sev []string
		for _, s := range []string{"debug", "info", "notice", "warning", "error", "critical"} {
			if events.SeverityRank(s) >= events.SeverityRank(q.MinSeverity) {
				sev = append(sev, s)
			}
		}
		in("severity", sev)
	}
	srcs := make([]string, 0, len(q.Sources))
	for _, s := range q.Sources {
		srcs = append(srcs, string(s))
	}
	in("source", srcs)
	for col, v := range map[string]string{"session_id": q.SessionID, "adapter_id": q.AdapterID, "device_id": q.DeviceID} {
		if v != "" {
			w, args = append(w, col+" = ?"), append(args, v)
		}
	}
	if !q.From.IsZero() {
		w, args = append(w, "ts >= ?"), append(args, db.EncodeTime(q.From))
	}
	if !q.To.IsZero() {
		w, args = append(w, "ts < ?"), append(args, db.EncodeTime(q.To))
	}
	return strings.Join(w, " AND "), args
}

// Prune deletes events older than olderThan. It first records the
// sequence high-water mark (Settings key events.seq) so ids are never
// reused after a restart, even when the newest event was pruned.
func (s *EventStore) Prune(ctx context.Context, olderThan time.Time) (int, error) {
	if _, err := s.saveMark(ctx); err != nil {
		return 0, err
	}
	n, err := s.repo.Prune(ctx, olderThan)
	return int(n), err
}

// saveMark persists and returns the current sequence high-water mark.
func (s *EventStore) saveMark(ctx context.Context) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seq, s.d.Settings().Set(ctx, KeyEventSeq, s.seq)
}

// EnforceRetention applies the configured row cap and age limits once and
// returns the number of events removed. Because ids are dense sequence
// numbers, the row cap is a primary-key range delete.
func (s *EventStore) EnforceRetention(ctx context.Context) (int, error) {
	seq, err := s.saveMark(ctx)
	if err != nil {
		return 0, err
	}
	now := s.now()
	var total int64
	del := func(q string, args ...any) error {
		res, err := s.d.ExecContext(ctx, s.d.Rebind("DELETE FROM events WHERE "+q), args...)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		total += n
		return nil
	}
	if s.opts.MaxAge > 0 {
		if err := del("ts < ? AND category <> ?", db.EncodeTime(now.Add(-s.opts.MaxAge)), "audit"); err != nil {
			return int(total), err
		}
	}
	if s.opts.AuditMaxAge > 0 {
		if err := del("ts < ? AND category = ?", db.EncodeTime(now.Add(-s.opts.AuditMaxAge)), "audit"); err != nil {
			return int(total), err
		}
	}
	if s.opts.MaxEvents > 0 && seq > uint64(s.opts.MaxEvents) {
		if err := del("id >= ? AND id <= ?", idLo, events.FormatID(seq-uint64(s.opts.MaxEvents))); err != nil {
			return int(total), err
		}
	}
	return int(total), nil
}

// RunRetention runs EnforceRetention now and then every interval (default
// 1h) until ctx is done. Errors are logged.
func (s *EventStore) RunRetention(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Hour
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if n, err := s.EnforceRetention(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.Warn("dbstore: event retention failed", "err", err)
		} else if n > 0 {
			slog.Info("dbstore: event retention", "removed", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// DefaultImportBatch bounds the foreign events moved per ImportForeign call.
const DefaultImportBatch = 500

// ImportFanoutMaxAge: imported events older than this are stored without
// live fan-out, so the first import after an upgrade (a backlog of old
// broker events) does not trigger notifications for stale events.
var ImportFanoutMaxAge = 2 * time.Minute

// ImportForeign moves events that other processes wrote straight into the
// events table (the broker: risk, audit and lock events with ULID or
// "<type>:<session>:<ts>" ids) into this store's id sequence: each is
// re-published (new ev_ id, original timestamp, live fan-out unless older
// than ImportFanoutMaxAge) and its
// original row deleted. Without this, queries — which only cover ev_ ids —
// would never return them. At most limit rows (<= 0: DefaultImportBatch)
// are moved, oldest first. A crash between publish and delete can
// duplicate an event, never lose one.
func (s *EventStore) ImportForeign(ctx context.Context, limit int) (int, error) {
	if limit <= 0 {
		limit = DefaultImportBatch
	}
	rows, err := s.d.QueryContext(ctx, s.d.Rebind("SELECT "+eventCols+" FROM events WHERE id < ? OR id >= ? ORDER BY ts, id LIMIT ?"), idLo, idHi, limit)
	if err != nil {
		return 0, err
	}
	var evs []contracts.Event
	for rows.Next() {
		ev, err := scanEvent(rows)
		if err != nil {
			rows.Close()
			return 0, err
		}
		evs = append(evs, ev)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	for _, ev := range evs {
		orig := ev.ID
		if !events.ValidSeverity(ev.Severity) {
			ev.Severity = "info"
		}
		if ev.Type == "" {
			ev.Type = "unknown"
		}
		live := s.now().Sub(ev.TS) < ImportFanoutMaxAge
		if _, err := s.publish(ctx, ev, live); err != nil {
			return n, err
		}
		if _, err := s.d.ExecContext(ctx, s.d.Rebind("DELETE FROM events WHERE id = ?"), orig); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// RunImport calls ImportForeign every interval (default 1s) until ctx is
// done, draining backlogs in batches. Errors are logged.
func (s *EventStore) RunImport(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		for {
			n, err := s.ImportForeign(ctx, DefaultImportBatch)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				slog.Warn("dbstore: importing broker events failed", "err", err)
				break
			}
			if n < DefaultImportBatch {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// AppendEvent implements api.EventRepo via Publish (live subscribers see it).
func (s *EventStore) AppendEvent(ctx context.Context, e contracts.Event) (contracts.Event, error) {
	return s.Publish(ctx, e)
}

// ListEvents implements api.EventRepo: ascending after Since, at most
// q.Limit events (limit <= 0 = 1000; capped at maxPage).
func (s *EventStore) ListEvents(ctx context.Context, q api.EventQuery) ([]contracts.Event, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 1000
	}
	limit = min(limit, maxPage)
	eq := events.Query{Since: q.Since}
	if q.Category != "" {
		eq.Categories = []string{q.Category}
	}
	out := []contracts.Event{}
	for len(out) < limit {
		eq.Limit = min(1000, limit-len(out))
		p, err := s.Query(ctx, eq)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Items...)
		if p.NextCursor == "" {
			break
		}
		eq.Since = p.NextCursor
	}
	return out, nil
}
