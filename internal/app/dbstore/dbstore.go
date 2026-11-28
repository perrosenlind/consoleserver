// Package dbstore implements the csd-app repository and persistence
// interfaces over the shared database (internal/db), so the app can be wired
// to durable storage in one place (Open).
//
// Design notes:
//
//   - Adapter field ownership (docs/02 §4): AdapterRepo.UpdateAdapter only
//     calls db.AdapterRepo.UpdateConfig; presence fields are never written.
//   - App/client-chosen IDs (workspaces, triggers, scripts, notification
//     targets) are stored as the document row id. db.DocRepo.Create always
//     assigns a ULID, so rows are inserted with an id-preserving
//     INSERT ... ON CONFLICT (id); updates go through db.DocRepo.Update so the
//     db layer's body validation (size limit, secret-key rejection for
//     notification_targets) always applies. Keyset listing by id is then the
//     table's primary key order. Doc name holds the display name (falling
//     back to the id when empty).
//   - Events use the events package's sequence IDs (events.FormatID,
//     "ev_%016x"): they are fixed width, so SQL text order equals sequence
//     order, `since` cursors work in SQL, and events.API's SSE de-duplication
//     (events.ParseID) keeps working. The counter resumes from the highest
//     persisted id at Open.
//   - Feature blobs without a table live in Settings keys (notify.routes,
//     transfer.services, storage.*).
package dbstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// Limits.
const (
	// maxPage bounds every list query (api handlers request up to
	// MaxPageSize+1 rows).
	maxPage = 10000
	// maxDocs bounds whole-table loads (LoadTriggers, Load, List).
	maxDocs = 10000
	// MaxWorkspaces mirrors api.MemWorkspaceRepo's capacity.
	MaxWorkspaces = 1000
	// opTimeout bounds calls made without a caller context.
	opTimeout = 10 * time.Second
)

// Options configure Open.
type Options struct {
	// MaxSubscribers bounds live event subscriptions (default 64).
	MaxSubscribers int
	// Event retention (docs/05 §5.4), applied by EventStore.EnforceRetention
	// / RunRetention. MaxEvents caps stored rows (default 200 000; <0 = no
	// cap). MaxAge drops non-audit events older than it (default 30 days;
	// <0 = keep). AuditMaxAge does the same for category "audit" (default
	// 365 days; <0 = keep).
	MaxEvents   int
	MaxAge      time.Duration
	AuditMaxAge time.Duration
	// Now is the clock (tests); default contracts.Now.
	Now func() time.Time
}

// Stores bundles every DB-backed implementation.
type Stores struct {
	Adapters   *AdapterRepo   // api.AdapterRepo
	Devices    *DeviceRepo    // api.DeviceRepo
	Groups     *GroupRepo     // api.GroupRepo
	Bookmarks  *BookmarkRepo  // api.BookmarkRepo
	Workspaces *WorkspaceRepo // api.WorkspaceRepo
	Events     *EventStore    // events.EventStore and api.EventRepo
	Triggers   *TriggerStore  // trigger.Persister
	Notify     *NotifyStore   // notify.Persister
	Scripts    *ScriptStore   // script.ScriptStore
	Transfer   *TransferStore // transfer.ConfigStore
	Storage    *StorageStore  // storage targets/routes/policies (Settings keys)
}

// Open builds all stores over d. It fails only if the event sequence cannot
// be recovered.
func Open(ctx context.Context, d *db.DB, o Options) (*Stores, error) {
	if d == nil {
		return nil, errors.New("dbstore: nil db")
	}
	if o.Now == nil {
		o.Now = contracts.Now
	}
	ev, err := NewEventStore(ctx, d, o)
	if err != nil {
		return nil, err
	}
	return &Stores{
		Adapters:   NewAdapterRepo(d),
		Devices:    NewDeviceRepo(d),
		Groups:     NewGroupRepo(d),
		Bookmarks:  NewBookmarkRepo(d),
		Workspaces: NewWorkspaceRepo(d),
		Events:     ev,
		Triggers:   NewTriggerStore(d),
		Notify:     NewNotifyStore(d),
		Scripts:    NewScriptStore(d),
		Transfer:   NewTransferStore(d),
		Storage:    NewStorageStore(d),
	}, nil
}

// notFound mirrors the api package's not-found error shape.
func notFound(kind, id string) *contracts.Error {
	return &contracts.Error{Code: contracts.ErrNotFound, Message: kind + " not found", Details: map[string]any{"id": id}}
}

// remapNotFound replaces a db not-found error with notFound(kind, id).
func remapNotFound(err error, kind, id string) error {
	if db.IsNotFound(err) {
		return notFound(kind, id)
	}
	return err
}

// clampLimit maps a ListQuery limit (<=0 = all) to a bounded SQL limit.
func clampLimit(n int) int {
	if n <= 0 || n > maxPage {
		return maxPage
	}
	return n
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// queryIDs runs a SELECT returning one string column.
func queryIDs(ctx context.Context, d *db.DB, q string, args ...any) ([]string, error) {
	rows, err := d.QueryContext(ctx, d.Rebind(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// docTable is a document table whose row ids are chosen by the app.
type docTable struct {
	d    *db.DB
	repo *db.DocRepo
	name string // table
	kind string // for error messages
	max  int    // row cap for new ids (0 = maxDocs)
	now  func() time.Time
	mu   sync.Mutex // serialises put's update-or-insert
}

func newDocTable(d *db.DB, table, kind string, max int) *docTable {
	if max <= 0 {
		max = maxDocs
	}
	return &docTable{d: d, repo: d.MustDocs(table), name: table, kind: kind, max: max, now: contracts.Now}
}

// put creates or replaces the row with id. Bodies are validated by
// db.DocRepo (Update runs its encoder before touching the row). A new row
// beyond the cap fails with ErrResourceLimit.
func (t *docTable) put(ctx context.Context, id, name string, enabled bool, body any) error {
	if strings.TrimSpace(id) == "" {
		return contracts.Errf(contracts.ErrInvalid, t.kind+" id required")
	}
	if strings.TrimSpace(name) == "" {
		name = id
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	_, err := t.repo.Update(ctx, id, name, body, enabled)
	if err == nil || !db.IsNotFound(err) {
		return err
	}
	// Body passed validation; the row is new.
	var n int
	if err := t.d.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+t.name).Scan(&n); err != nil {
		return err
	}
	if n >= t.max {
		return contracts.Errf(contracts.ErrResourceLimit, t.kind+" table full")
	}
	b, err := encodeBody(body)
	if err != nil {
		return err
	}
	ts := db.EncodeTime(t.now())
	_, err = t.d.ExecContext(ctx, t.d.Rebind("INSERT INTO "+t.name+
		" (id, name, body, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)"+
		" ON CONFLICT (id) DO UPDATE SET name = excluded.name, body = excluded.body, enabled = excluded.enabled, updated_at = excluded.updated_at"),
		id, name, b, b2i(enabled), ts, ts)
	if err != nil {
		return fmt.Errorf("dbstore: %s: %w", t.name, err)
	}
	return nil
}

// get returns the row with id.
func (t *docTable) get(ctx context.Context, id string) (db.Doc, error) {
	d, err := t.repo.Get(ctx, id)
	return d, remapNotFound(err, t.kind, id)
}

// del removes the row; with idempotent, a missing row is not an error.
func (t *docTable) del(ctx context.Context, id string, idempotent bool) error {
	err := t.repo.Delete(ctx, id)
	if idempotent && db.IsNotFound(err) {
		return nil
	}
	return remapNotFound(err, t.kind, id)
}

// list returns up to limit rows with id > after in id order (limit <= 0 =
// up to maxDocs).
func (t *docTable) list(ctx context.Context, after string, limit int) ([]db.Doc, error) {
	if limit <= 0 || limit > maxDocs {
		limit = maxDocs
	}
	out := []db.Doc{}
	for len(out) < limit {
		p, err := t.repo.List(ctx, db.DocListOptions{ListOptions: db.ListOptions{Cursor: after, Limit: min(1000, limit-len(out))}})
		if err != nil {
			return nil, err
		}
		out = append(out, p.Items...)
		if p.NextCursor == "" {
			break
		}
		after = p.NextCursor
	}
	return out, nil
}

// encodeBody marshals body as db.DocRepo does (it has already validated it).
func encodeBody(body any) (string, error) {
	if raw, ok := body.(json.RawMessage); ok {
		return string(raw), nil
	}
	b, err := json.Marshal(body)
	return string(b), err
}

// decodeAll decodes rows into T, skipping (and logging) undecodable ones so
// one corrupt row cannot block startup.
func decodeAll[T any](table string, docs []db.Doc) []T {
	out := make([]T, 0, len(docs))
	for _, d := range docs {
		var v T
		if err := d.Decode(&v); err != nil {
			slog.Warn("dbstore: skipping undecodable row", "table", table, "id", d.ID, "err", err)
			continue
		}
		out = append(out, v)
	}
	return out
}

// bgCtx returns a bounded context for interfaces without one.
func bgCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), opTimeout)
}
