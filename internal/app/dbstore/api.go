package dbstore

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

var (
	_ api.AdapterRepo   = (*AdapterRepo)(nil)
	_ api.DeviceRepo    = (*DeviceRepo)(nil)
	_ api.GroupRepo     = (*GroupRepo)(nil)
	_ api.BookmarkRepo  = (*BookmarkRepo)(nil)
	_ api.WorkspaceRepo = (*WorkspaceRepo)(nil)
)

// ---- adapters ----

// AdapterRepo is a DB-backed api.AdapterRepo. It only ever writes
// user-configured fields (db.AdapterRepo.UpdateConfig); presence fields are
// broker-owned.
type AdapterRepo struct {
	d *db.DB
	r *db.AdapterRepo
}

// NewAdapterRepo returns an adapter repo over d.
func NewAdapterRepo(d *db.DB) *AdapterRepo { return &AdapterRepo{d: d, r: d.Adapters()} }

// ListAdapters implements api.AdapterRepo (keyset by id ascending).
func (r *AdapterRepo) ListAdapters(ctx context.Context, f api.AdapterFilter, q api.ListQuery) ([]contracts.Adapter, error) {
	sq := "SELECT id FROM adapters WHERE id > ?"
	args := []any{q.After}
	if f.Configured != nil {
		sq, args = sq+" AND configured = ?", append(args, b2i(*f.Configured))
	}
	ids, err := queryIDs(ctx, r.d, sq+" ORDER BY id LIMIT ?", append(args, clampLimit(q.Limit))...)
	if err != nil {
		return nil, err
	}
	out := make([]contracts.Adapter, 0, len(ids))
	for _, id := range ids {
		a, err := r.r.Get(ctx, id)
		if db.IsNotFound(err) { // deleted concurrently
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// GetAdapter implements api.AdapterRepo.
func (r *AdapterRepo) GetAdapter(ctx context.Context, id string) (contracts.Adapter, error) {
	a, err := r.r.Get(ctx, id)
	return a, remapNotFound(err, "adapter", id)
}

// UpdateAdapter implements api.AdapterRepo: user fields only.
func (r *AdapterRepo) UpdateAdapter(ctx context.Context, id string, p api.AdapterPatch) (contracts.Adapter, error) {
	a, err := r.r.UpdateConfig(ctx, id, db.AdapterConfig{
		Name: p.Name, Settings: p.Settings, BackgroundLog: p.BackgroundLog, DeviceID: p.DeviceID, Configured: p.Configured,
	})
	return a, remapNotFound(err, "adapter", id)
}

// ---- devices ----

// DeviceRepo is a DB-backed api.DeviceRepo. Differences from MemDeviceRepo
// (enforced by the schema): names are required and unique, and Groups must
// reference existing group IDs (ErrInvalid otherwise).
type DeviceRepo struct {
	d  *db.DB
	r  *db.DeviceRepo
	mu sync.Mutex // serialises read-modify-write patches
}

// NewDeviceRepo returns a device repo over d.
func NewDeviceRepo(d *db.DB) *DeviceRepo { return &DeviceRepo{d: d, r: d.Devices()} }

// ListDevices implements api.DeviceRepo (keyset by id; group "" = all).
func (r *DeviceRepo) ListDevices(ctx context.Context, group string, q api.ListQuery) ([]contracts.Device, error) {
	var (
		ids []string
		err error
	)
	if group == "" {
		ids, err = queryIDs(ctx, r.d, "SELECT id FROM devices WHERE id > ? ORDER BY id LIMIT ?", q.After, clampLimit(q.Limit))
	} else {
		ids, err = queryIDs(ctx, r.d, "SELECT device_id FROM device_group_members WHERE group_id = ? AND device_id > ? ORDER BY device_id LIMIT ?",
			group, q.After, clampLimit(q.Limit))
	}
	if err != nil {
		return nil, err
	}
	out := make([]contracts.Device, 0, len(ids))
	for _, id := range ids {
		dv, err := r.r.Get(ctx, id)
		if db.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, dv)
	}
	return out, nil
}

// GetDevice implements api.DeviceRepo.
func (r *DeviceRepo) GetDevice(ctx context.Context, id string) (contracts.Device, error) {
	dv, err := r.r.Get(ctx, id)
	return dv, remapNotFound(err, "device", id)
}

// CreateDevice implements api.DeviceRepo; an existing id or name conflicts.
func (r *DeviceRepo) CreateDevice(ctx context.Context, dv contracts.Device) (contracts.Device, error) {
	if dv.ID == "" {
		dv.ID = api.NewID()
	}
	dv.Groups, dv.Labels = slices.Clone(dv.Groups), maps.Clone(dv.Labels)
	if err := r.r.Create(ctx, &dv); err != nil {
		return contracts.Device{}, err
	}
	return r.GetDevice(ctx, dv.ID)
}

// UpdateDevice implements api.DeviceRepo.
func (r *DeviceRepo) UpdateDevice(ctx context.Context, id string, p api.DevicePatch) (contracts.Device, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	dv, err := r.GetDevice(ctx, id)
	if err != nil {
		return contracts.Device{}, err
	}
	dv.Groups = nil // nil keeps membership in db.DeviceRepo.Update
	if err := p.ApplyName(&dv); err != nil {
		return contracts.Device{}, err
	}
	if p.Groups != nil {
		dv.Groups = append([]string{}, *p.Groups...) // non-nil, even when empty
	}
	if p.Inventory != nil {
		dv.Inventory = *p.Inventory
	}
	if p.Labels != nil {
		dv.Labels = maps.Clone(*p.Labels)
	}
	out, err := r.r.Update(ctx, dv)
	return out, remapNotFound(err, "device", id)
}

// DeleteDevice implements api.DeviceRepo.
func (r *DeviceRepo) DeleteDevice(ctx context.Context, id string) error {
	return remapNotFound(r.r.Delete(ctx, id), "device", id)
}

// ---- groups ----

// GroupRepo is a DB-backed api.GroupRepo. device_groups has no labels
// column, so labels are kept in the Settings key "group.labels.<id>".
type GroupRepo struct {
	d  *db.DB
	r  *db.GroupRepo
	s  *db.SettingsRepo
	mu sync.Mutex // serialises create's name check and patches
}

// NewGroupRepo returns a group repo over d.
func NewGroupRepo(d *db.DB) *GroupRepo { return &GroupRepo{d: d, r: d.Groups(), s: d.Settings()} }

func groupLabelsKey(id string) string { return "group.labels." + id }

func (r *GroupRepo) labels(ctx context.Context, id string) (map[string]string, error) {
	var m map[string]string
	err := r.s.Get(ctx, groupLabelsKey(id), &m)
	if db.IsNotFound(err) {
		return nil, nil
	}
	if len(m) == 0 {
		m = nil
	}
	return m, err
}

func (r *GroupRepo) setLabels(ctx context.Context, id string, m map[string]string) error {
	if len(m) == 0 {
		return r.s.Delete(ctx, groupLabelsKey(id))
	}
	return r.s.Set(ctx, groupLabelsKey(id), m)
}

func scanGroupRow(s interface{ Scan(...any) error }) (contracts.DeviceGroup, error) {
	var g contracts.DeviceGroup
	err := s.Scan(&g.ID, &g.Name, &g.Description)
	return g, err
}

// ListGroups implements api.GroupRepo (keyset by id).
func (r *GroupRepo) ListGroups(ctx context.Context, q api.ListQuery) ([]contracts.DeviceGroup, error) {
	rows, err := r.d.QueryContext(ctx, r.d.Rebind("SELECT id, name, description FROM device_groups WHERE id > ? ORDER BY id LIMIT ?"),
		q.After, clampLimit(q.Limit))
	if err != nil {
		return nil, err
	}
	out := []contracts.DeviceGroup{}
	for rows.Next() {
		g, err := scanGroupRow(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, g)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Labels, err = r.labels(ctx, out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// GetGroup implements api.GroupRepo.
func (r *GroupRepo) GetGroup(ctx context.Context, id string) (contracts.DeviceGroup, error) {
	g, err := scanGroupRow(r.d.QueryRowContext(ctx, r.d.Rebind("SELECT id, name, description FROM device_groups WHERE id = ?"), id))
	if errors.Is(err, sql.ErrNoRows) {
		return g, notFound("group", id)
	}
	if err != nil {
		return g, err
	}
	g.Labels, err = r.labels(ctx, id)
	return g, err
}

// CreateGroup implements api.GroupRepo; names conflict case-insensitively.
func (r *GroupRepo) CreateGroup(ctx context.Context, g contracts.DeviceGroup) (contracts.DeviceGroup, error) {
	if g.ID == "" {
		g.ID = api.NewID()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var n int
	if err := r.d.QueryRowContext(ctx, r.d.Rebind("SELECT COUNT(*) FROM device_groups WHERE lower(name) = lower(?)"), g.Name).Scan(&n); err != nil {
		return contracts.DeviceGroup{}, err
	}
	if n > 0 {
		return contracts.DeviceGroup{}, &contracts.Error{Code: contracts.ErrConflict, Message: "group name already exists", Details: map[string]any{"name": g.Name}}
	}
	dg := db.Group{ID: g.ID, Name: g.Name, Description: g.Description}
	if err := r.r.Create(ctx, &dg); err != nil {
		return contracts.DeviceGroup{}, err
	}
	g.Labels = maps.Clone(g.Labels)
	if err := r.setLabels(ctx, g.ID, g.Labels); err != nil {
		return contracts.DeviceGroup{}, err
	}
	if len(g.Labels) == 0 {
		g.Labels = nil
	}
	return g, nil
}

// UpdateGroup implements api.GroupRepo.
func (r *GroupRepo) UpdateGroup(ctx context.Context, id string, p api.GroupPatch) (contracts.DeviceGroup, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	g, err := r.GetGroup(ctx, id)
	if err != nil {
		return g, err
	}
	if p.Name != nil {
		g.Name = *p.Name
	}
	if p.Description != nil {
		g.Description = *p.Description
	}
	if p.Name != nil || p.Description != nil {
		if _, err := r.r.Update(ctx, id, g.Name, g.Description); err != nil {
			return contracts.DeviceGroup{}, remapNotFound(err, "group", id)
		}
	}
	if p.Labels != nil {
		g.Labels = maps.Clone(*p.Labels)
		if err := r.setLabels(ctx, id, g.Labels); err != nil {
			return contracts.DeviceGroup{}, err
		}
		if len(g.Labels) == 0 {
			g.Labels = nil
		}
	}
	return g, nil
}

// DeleteGroup implements api.GroupRepo (memberships cascade).
func (r *GroupRepo) DeleteGroup(ctx context.Context, id string) error {
	if err := r.r.Delete(ctx, id); err != nil {
		return remapNotFound(err, "group", id)
	}
	return r.s.Delete(ctx, groupLabelsKey(id))
}

// ---- bookmarks ----

// BookmarkRepo is a DB-backed api.BookmarkRepo.
type BookmarkRepo struct{ d *db.DB }

// NewBookmarkRepo returns a bookmark repo over d.
func NewBookmarkRepo(d *db.DB) *BookmarkRepo { return &BookmarkRepo{d: d} }

const bookmarkCols = "id, session_id, adapter_id, ts, comment, created_by"

// ListBookmarks implements api.BookmarkRepo (keyset by id; session "" = all).
func (r *BookmarkRepo) ListBookmarks(ctx context.Context, sessionID string, q api.ListQuery) ([]contracts.Bookmark, error) {
	sq := "SELECT " + bookmarkCols + " FROM bookmarks WHERE id > ?"
	args := []any{q.After}
	if sessionID != "" {
		sq, args = sq+" AND session_id = ?", append(args, sessionID)
	}
	rows, err := r.d.QueryContext(ctx, r.d.Rebind(sq+" ORDER BY id LIMIT ?"), append(args, clampLimit(q.Limit))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []contracts.Bookmark{}
	for rows.Next() {
		var (
			b       contracts.Bookmark
			adapter sql.NullString
			ts, by  string
		)
		if err := rows.Scan(&b.ID, &b.SessionID, &adapter, &ts, &b.Comment, &by); err != nil {
			return nil, err
		}
		b.AdapterID, b.CreatedBy = adapter.String, contracts.Source(by)
		if b.TS, err = db.DecodeTime(ts); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// PutBookmark implements api.BookmarkRepo: an upsert by id.
func (r *BookmarkRepo) PutBookmark(ctx context.Context, b contracts.Bookmark) error {
	if b.SessionID == "" {
		return contracts.Errf(contracts.ErrInvalid, "bookmark session_id required")
	}
	if b.ID == "" {
		b.ID = api.NewID()
	}
	if b.TS.IsZero() {
		b.TS = contracts.Now()
	}
	adapter := sql.NullString{String: b.AdapterID, Valid: b.AdapterID != ""}
	_, err := r.d.ExecContext(ctx, r.d.Rebind("INSERT INTO bookmarks ("+bookmarkCols+") VALUES (?, ?, ?, ?, ?, ?)"+
		" ON CONFLICT (id) DO UPDATE SET session_id = excluded.session_id, adapter_id = excluded.adapter_id,"+
		" ts = excluded.ts, comment = excluded.comment, created_by = excluded.created_by"),
		b.ID, b.SessionID, adapter, db.EncodeTime(b.TS), b.Comment, string(b.CreatedBy))
	return err
}

// ---- workspaces ----

// WorkspaceRepo is a DB-backed api.WorkspaceRepo over db.TableWorkspaces.
// The client-chosen workspace id is the row id; the body is the full
// api.Workspace.
type WorkspaceRepo struct{ t *docTable }

// NewWorkspaceRepo returns a workspace repo over d.
func NewWorkspaceRepo(d *db.DB) *WorkspaceRepo {
	return &WorkspaceRepo{t: newDocTable(d, db.TableWorkspaces, "workspace", MaxWorkspaces)}
}

func decodeWorkspace(d db.Doc) (api.Workspace, error) {
	var w api.Workspace
	if err := d.Decode(&w); err != nil {
		return w, err
	}
	w.ID = d.ID
	return w, nil
}

// ListWorkspaces implements api.WorkspaceRepo (keyset by id).
func (r *WorkspaceRepo) ListWorkspaces(ctx context.Context, q api.ListQuery) ([]api.Workspace, error) {
	docs, err := r.t.list(ctx, q.After, q.Limit)
	if err != nil {
		return nil, err
	}
	return decodeAll[api.Workspace](r.t.name, docs), nil
}

// GetWorkspace implements api.WorkspaceRepo.
func (r *WorkspaceRepo) GetWorkspace(ctx context.Context, id string) (api.Workspace, error) {
	d, err := r.t.get(ctx, id)
	if err != nil {
		return api.Workspace{}, err
	}
	return decodeWorkspace(d)
}

// PutWorkspace implements api.WorkspaceRepo: upsert by id, sets UpdatedAt.
func (r *WorkspaceRepo) PutWorkspace(ctx context.Context, w api.Workspace) (api.Workspace, error) {
	w.UpdatedAt = time.Now().UTC()
	if len(strings.TrimSpace(string(w.Layout))) == 0 {
		w.Layout = []byte("null")
	}
	if err := r.t.put(ctx, w.ID, w.Name, true, w); err != nil {
		return api.Workspace{}, err
	}
	return w, nil
}

// DeleteWorkspace implements api.WorkspaceRepo.
func (r *WorkspaceRepo) DeleteWorkspace(ctx context.Context, id string) error {
	return r.t.del(ctx, id, false)
}
