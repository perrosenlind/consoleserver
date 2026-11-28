package store

import (
	"context"
	"slices"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// CursorKeyPrefix prefixes the settings keys holding agent stream cursors
// ("broker.agent_cursor/<port key>"); one row per adapter ever streamed.
const CursorKeyPrefix = "broker.agent_cursor/"

// maxBookmarks bounds ListBookmarks.
const maxBookmarks = 1000

// DB is the production Store over the shared database (internal/db):
// events -> events, bookmarks -> bookmarks, sessions -> sessions_meta (the
// record is kept in the session JSON body, including log_key and
// head_seq), agent cursors -> settings.
type DB struct{ d *db.DB }

var _ Store = (*DB)(nil)

// NewDB returns a Store backed by d.
func NewDB(d *db.DB) *DB { return &DB{d: d} }

// AppendEvent stores an audit event. Broker-generated ids ("ev_<hex>") are
// replaced by time-ordered ULIDs so the app's ?since=<id> paging, which
// orders by id, sees events in time order.
func (s *DB) AppendEvent(ctx context.Context, ev contracts.Event) error {
	if ev.ID == "" || strings.HasPrefix(ev.ID, "ev_") {
		ev.ID = db.NewID()
	}
	return s.d.Events().Append(ctx, &ev)
}

func (s *DB) SaveBookmark(ctx context.Context, b contracts.Bookmark) error {
	return s.d.Bookmarks().Create(ctx, &b)
}

func (s *DB) ListBookmarks(ctx context.Context, sessionID string) ([]contracts.Bookmark, error) {
	return s.d.Bookmarks().ListBySession(ctx, sessionID, maxBookmarks)
}

func (s *DB) SaveSession(ctx context.Context, rec SessionRecord) error {
	if err := s.d.SessionsMeta().Upsert(ctx, contracts.Session{
		ID: rec.ID, Kind: rec.Kind, Target: rec.Target, Title: rec.Title, State: rec.State, TXMode: rec.TXMode,
		HeadSeq: rec.HeadSeq, LogKey: rec.LogKey, CreatedAt: rec.CreatedAt,
	}); err != nil {
		return err
	}
	if rec.ClosedAt != nil {
		return s.d.SessionsMeta().MarkClosed(ctx, rec.ID, *rec.ClosedAt)
	}
	return nil
}

func fromMeta(m db.SessionMeta) SessionRecord {
	r := SessionRecord{ID: m.Session.ID, Kind: m.Session.Kind, Target: m.Session.Target, Title: m.Session.Title,
		LogKey: m.Session.LogKey, State: m.Session.State, TXMode: m.Session.TXMode, HeadSeq: m.Session.HeadSeq,
		CreatedAt: m.Session.CreatedAt}
	if !m.ClosedAt.IsZero() {
		t := m.ClosedAt
		r.ClosedAt = &t
	}
	return r
}

func (s *DB) GetSession(ctx context.Context, id string) (SessionRecord, error) {
	m, err := s.d.SessionsMeta().Get(ctx, id)
	if err != nil {
		return SessionRecord{}, err
	}
	return fromMeta(m), nil
}

func (s *DB) ListOpenSessions(ctx context.Context) ([]SessionRecord, error) {
	ms, err := s.d.SessionsMeta().List(ctx, true, 10000)
	if err != nil {
		return nil, err
	}
	out := make([]SessionRecord, 0, len(ms))
	for _, m := range ms {
		out = append(out, fromMeta(m))
	}
	slices.Reverse(out) // List is newest first
	return out, nil
}

func (s *DB) GetAgentCursor(ctx context.Context, key string) (uint64, bool, error) {
	var v uint64
	err := s.d.Settings().Get(ctx, CursorKeyPrefix+key, &v)
	if db.IsNotFound(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return v, true, nil
}

func (s *DB) SetAgentCursor(ctx context.Context, key string, seq uint64) error {
	return s.d.Settings().Set(ctx, CursorKeyPrefix+key, seq)
}
