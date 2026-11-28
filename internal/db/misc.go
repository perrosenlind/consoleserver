package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ---- bookmarks ----

// BookmarkRepo stores session bookmarks (§18).
type BookmarkRepo struct{ c conn }

// Bookmarks returns the bookmark repository.
func (d *DB) Bookmarks() *BookmarkRepo { return &BookmarkRepo{d.conn()} }

const bookmarkCols = "id, session_id, adapter_id, ts, comment, created_by"

func scanBookmark(s scanner) (contracts.Bookmark, error) {
	var b contracts.Bookmark
	var adapter sql.NullString
	var ts, by string
	if err := s.Scan(&b.ID, &b.SessionID, &adapter, &ts, &b.Comment, &by); err != nil {
		return b, err
	}
	b.AdapterID, b.CreatedBy = adapter.String, contracts.Source(by)
	var err error
	b.TS, err = DecodeTime(ts)
	return b, err
}

// Create inserts a bookmark; empty ID and zero TS are filled in.
func (r *BookmarkRepo) Create(ctx context.Context, b *contracts.Bookmark) error {
	if b.SessionID == "" {
		return contracts.Errf(contracts.ErrInvalid, "bookmark session_id required")
	}
	if b.ID == "" {
		b.ID = NewID()
	}
	if b.TS.IsZero() {
		b.TS = now()
	}
	b.TS = b.TS.UTC()
	_, err := r.c.exec(ctx, "INSERT INTO bookmarks ("+bookmarkCols+") VALUES (?, ?, ?, ?, ?, ?)",
		b.ID, b.SessionID, nullStr(b.AdapterID), EncodeTime(b.TS), b.Comment, string(b.CreatedBy))
	return mapErr("bookmark", err)
}

// Get returns one bookmark.
func (r *BookmarkRepo) Get(ctx context.Context, id string) (contracts.Bookmark, error) {
	b, err := scanBookmark(r.c.queryRow(ctx, "SELECT "+bookmarkCols+" FROM bookmarks WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return b, notFound("bookmark", id)
	}
	return b, err
}

func (r *BookmarkRepo) list(ctx context.Context, q string, args ...any) ([]contracts.Bookmark, error) {
	rows, err := r.c.query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []contracts.Bookmark{}
	for rows.Next() {
		b, err := scanBookmark(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// ListBySession returns a session's bookmarks in time order.
func (r *BookmarkRepo) ListBySession(ctx context.Context, sessionID string, limit int) ([]contracts.Bookmark, error) {
	return r.list(ctx, "SELECT "+bookmarkCols+" FROM bookmarks WHERE session_id = ? ORDER BY ts, id LIMIT ?",
		sessionID, clampLimit(limit, 1000, maxList))
}

// ListByAdapter returns an adapter's bookmarks with from <= ts < to (zero
// bounds are open).
func (r *BookmarkRepo) ListByAdapter(ctx context.Context, adapterID string, from, to time.Time, limit int) ([]contracts.Bookmark, error) {
	q := "SELECT " + bookmarkCols + " FROM bookmarks WHERE adapter_id = ?"
	args := []any{adapterID}
	if !from.IsZero() {
		q, args = q+" AND ts >= ?", append(args, EncodeTime(from))
	}
	if !to.IsZero() {
		q, args = q+" AND ts < ?", append(args, EncodeTime(to))
	}
	return r.list(ctx, q+" ORDER BY ts, id LIMIT ?", append(args, clampLimit(limit, 1000, maxList))...)
}

// Delete removes a bookmark.
func (r *BookmarkRepo) Delete(ctx context.Context, id string) error {
	return deleteByID(ctx, r.c, "bookmarks", "bookmark", id)
}

// ---- events ----

// EventRepo stores system events. IDs are ULIDs, so id order is time order
// and an id is a valid "since" cursor.
type EventRepo struct{ c conn }

// Events returns the event repository.
func (d *DB) Events() *EventRepo { return &EventRepo{d.conn()} }

// Append stores an event; empty ID, zero TS and empty Severity are filled.
func (r *EventRepo) Append(ctx context.Context, e *contracts.Event) error {
	if e.Category == "" || e.Type == "" {
		return contracts.Errf(contracts.ErrInvalid, "event category and type required")
	}
	if e.ID == "" {
		e.ID = NewID()
	}
	if e.TS.IsZero() {
		e.TS = now()
	}
	e.TS = e.TS.UTC()
	if e.Severity == "" {
		e.Severity = "info"
	}
	data := []byte("{}")
	if len(e.Data) > 0 {
		var err error
		if data, err = json.Marshal(e.Data); err != nil {
			return contracts.Errf(contracts.ErrInvalid, "event data: "+err.Error())
		}
	}
	_, err := r.c.exec(ctx, `INSERT INTO events (id, ts, severity, category, type, message, session_id, adapter_id, device_id, source, data)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, EncodeTime(e.TS), e.Severity, e.Category, e.Type, e.Message, nullStr(e.SessionID), nullStr(e.AdapterID),
		nullStr(e.DeviceID), nullStr(string(e.Source)), string(data))
	return mapErr("event", err)
}

// EventFilter selects events for List.
type EventFilter struct {
	SinceID  string // exclusive cursor
	Category string
	From, To time.Time // optional ts bounds, from <= ts < to
	Limit    int       // default 100, max 1000
}

// List returns events after SinceID in id order, with a next cursor when
// more may exist.
func (r *EventRepo) List(ctx context.Context, f EventFilter) (contracts.Page[contracts.Event], error) {
	limit := clampLimit(f.Limit, 100, 1000)
	q := "SELECT id, ts, severity, category, type, message, session_id, adapter_id, device_id, source, data FROM events WHERE id > ?"
	args := []any{f.SinceID}
	if f.Category != "" {
		q, args = q+" AND category = ?", append(args, f.Category)
	}
	if !f.From.IsZero() {
		q, args = q+" AND ts >= ?", append(args, EncodeTime(f.From))
	}
	if !f.To.IsZero() {
		q, args = q+" AND ts < ?", append(args, EncodeTime(f.To))
	}
	page := contracts.Page[contracts.Event]{Items: []contracts.Event{}}
	rows, err := r.c.query(ctx, q+" ORDER BY id LIMIT ?", append(args, limit)...)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			e                  contracts.Event
			ts, data           string
			sid, aid, did, src sql.NullString
		)
		if err := rows.Scan(&e.ID, &ts, &e.Severity, &e.Category, &e.Type, &e.Message, &sid, &aid, &did, &src, &data); err != nil {
			return page, err
		}
		e.SessionID, e.AdapterID, e.DeviceID, e.Source = sid.String, aid.String, did.String, contracts.Source(src.String)
		if e.TS, err = DecodeTime(ts); err != nil {
			return page, err
		}
		if err := json.Unmarshal([]byte(data), &e.Data); err != nil {
			return page, err
		}
		if len(e.Data) == 0 {
			e.Data = nil
		}
		page.Items = append(page.Items, e)
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	if len(page.Items) == limit {
		page.NextCursor = page.Items[len(page.Items)-1].ID
	}
	return page, nil
}

// Prune deletes events older than before and returns the number removed.
func (r *EventRepo) Prune(ctx context.Context, before time.Time) (int64, error) {
	res, err := r.c.exec(ctx, "DELETE FROM events WHERE ts < ?", EncodeTime(before))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ---- settings ----

// SettingsRepo is a key/value store of JSON values.
type SettingsRepo struct{ c conn }

// Settings returns the settings repository.
func (d *DB) Settings() *SettingsRepo { return &SettingsRepo{d.conn()} }

// Get decodes the value of key into out.
func (r *SettingsRepo) Get(ctx context.Context, key string, out any) error {
	var v string
	err := r.c.queryRow(ctx, "SELECT value FROM settings WHERE key = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return notFound("setting", key)
	}
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(v), out)
}

// Set stores v (JSON-encoded) under key, replacing any previous value.
func (r *SettingsRepo) Set(ctx context.Context, key string, v any) error {
	if key == "" {
		return contracts.Errf(contracts.ErrInvalid, "setting key required")
	}
	b, err := json.Marshal(v)
	if err != nil {
		return contracts.Errf(contracts.ErrInvalid, "setting value: "+err.Error())
	}
	_, err = r.c.exec(ctx, `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, string(b), EncodeTime(now()))
	return err
}

// Delete removes key (idempotent).
func (r *SettingsRepo) Delete(ctx context.Context, key string) error {
	_, err := r.c.exec(ctx, "DELETE FROM settings WHERE key = ?", key)
	return err
}

// All returns every setting as raw JSON.
func (r *SettingsRepo) All(ctx context.Context) (map[string]json.RawMessage, error) {
	rows, err := r.c.query(ctx, "SELECT key, value FROM settings ORDER BY key LIMIT ?", maxList)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]json.RawMessage{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = json.RawMessage(v)
	}
	return out, rows.Err()
}

// ---- sessions_meta ----

// SessionMeta is a persisted session definition/history entry.
type SessionMeta struct {
	Session  contracts.Session
	ClosedAt time.Time // zero while open
}

// SessionMetaRepo persists session definitions and history.
type SessionMetaRepo struct{ c conn }

// SessionsMeta returns the session metadata repository.
func (d *DB) SessionsMeta() *SessionMetaRepo { return &SessionMetaRepo{d.conn()} }

// Upsert stores the session (full JSON in body, key fields in columns).
// Live client attachments are not persisted.
func (r *SessionMetaRepo) Upsert(ctx context.Context, s contracts.Session) error {
	if s.ID == "" {
		return contracts.Errf(contracts.ErrInvalid, "session id required")
	}
	if s.CreatedAt.IsZero() {
		s.CreatedAt = now()
	}
	s.Clients = nil
	body, _ := json.Marshal(s)
	t := EncodeTime(now())
	_, err := r.c.exec(ctx, `INSERT INTO sessions_meta (id, kind, target, title, state, tx_mode, logging, body, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET kind = excluded.kind, target = excluded.target, title = excluded.title,
		state = excluded.state, tx_mode = excluded.tx_mode, logging = excluded.logging, body = excluded.body,
		updated_at = excluded.updated_at`,
		s.ID, string(s.Kind), s.Target, s.Title, string(s.State), string(s.TXMode), b2i(s.Logging), string(body),
		EncodeTime(s.CreatedAt), t)
	return err
}

// MarkClosed records the session as closed at t.
func (r *SessionMetaRepo) MarkClosed(ctx context.Context, id string, t time.Time) error {
	if t.IsZero() {
		t = now()
	}
	res, err := r.c.exec(ctx, "UPDATE sessions_meta SET state = ?, closed_at = ?, updated_at = ? WHERE id = ?",
		string(contracts.SessionClosed), EncodeTime(t), EncodeTime(now()), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return notFound("session", id)
	}
	return nil
}

func scanSessionMeta(s scanner) (SessionMeta, error) {
	var m SessionMeta
	var body, state string
	var closed sql.NullString
	if err := s.Scan(&body, &state, &closed); err != nil {
		return m, err
	}
	if err := json.Unmarshal([]byte(body), &m.Session); err != nil {
		return m, err
	}
	m.Session.State = contracts.SessionState(state)
	m.Session.Clients = []contracts.Attachment{}
	var err error
	m.ClosedAt, err = DecodeTime(closed.String)
	return m, err
}

// Get returns one session entry.
func (r *SessionMetaRepo) Get(ctx context.Context, id string) (SessionMeta, error) {
	m, err := scanSessionMeta(r.c.queryRow(ctx, "SELECT body, state, closed_at FROM sessions_meta WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return m, notFound("session", id)
	}
	return m, err
}

// List returns sessions, newest first; openOnly excludes closed ones.
func (r *SessionMetaRepo) List(ctx context.Context, openOnly bool, limit int) ([]SessionMeta, error) {
	q := "SELECT body, state, closed_at FROM sessions_meta"
	if openOnly {
		q += " WHERE closed_at IS NULL"
	}
	rows, err := r.c.query(ctx, q+" ORDER BY created_at DESC, id DESC LIMIT ?", clampLimit(limit, 100, maxList))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SessionMeta{}
	for rows.Next() {
		m, err := scanSessionMeta(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Delete removes a session entry.
func (r *SessionMetaRepo) Delete(ctx context.Context, id string) error {
	return deleteByID(ctx, r.c, "sessions_meta", "session", id)
}
