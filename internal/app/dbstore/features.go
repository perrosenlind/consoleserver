package dbstore

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/perrosenlind/consoleserver/internal/app/notify"
	"github.com/perrosenlind/consoleserver/internal/app/script"
	"github.com/perrosenlind/consoleserver/internal/app/storage"
	"github.com/perrosenlind/consoleserver/internal/app/transfer"
	"github.com/perrosenlind/consoleserver/internal/app/trigger"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

var (
	_ trigger.Persister    = (*TriggerStore)(nil)
	_ notify.Persister     = (*NotifyStore)(nil)
	_ script.ScriptStore   = (*ScriptStore)(nil)
	_ transfer.ConfigStore = (*TransferStore)(nil)
)

// Settings keys for feature blobs.
const (
	KeyNotifyRoutes     = "notify.routes"
	KeyTransferServices = "transfer.services"
	KeyStorageTargets   = "storage.targets"
	KeyStorageRoutes    = "storage.routes"
	KeyStoragePolicies  = "storage.policies"
)

// MaxStorageItems bounds each storage.* blob.
const MaxStorageItems = 256

// MaxTransferServices bounds the transfer.services blob.
const MaxTransferServices = 256

// ---- triggers ----

// TriggerStore is a trigger.Persister over db.TableTriggers (row id =
// trigger id). DeleteTrigger is idempotent: built-in default triggers live
// only in the engine until saved.
type TriggerStore struct{ t *docTable }

// NewTriggerStore returns a trigger store over d.
func NewTriggerStore(d *db.DB) *TriggerStore {
	return &TriggerStore{t: newDocTable(d, db.TableTriggers, "trigger", 0)}
}

// LoadTriggers implements trigger.Persister (id order).
func (s *TriggerStore) LoadTriggers(ctx context.Context) ([]trigger.Trigger, error) {
	docs, err := s.t.list(ctx, "", 0)
	if err != nil {
		return nil, err
	}
	return decodeAll[trigger.Trigger](s.t.name, docs), nil
}

// SaveTrigger implements trigger.Persister (upsert by id).
func (s *TriggerStore) SaveTrigger(ctx context.Context, t trigger.Trigger) error {
	return s.t.put(ctx, t.ID, t.Name, t.Enabled, t)
}

// DeleteTrigger implements trigger.Persister.
func (s *TriggerStore) DeleteTrigger(ctx context.Context, id string) error {
	return s.t.del(ctx, id, true)
}

// ---- notify ----

// NotifyStore is a notify.Persister: targets in db.TableNotificationTargets
// (which rejects secret-looking keys with values, e.g. a header named
// "Token"; secrets must be *_ref references), routes as one blob under
// Settings key notify.routes. Deletes are idempotent.
type NotifyStore struct {
	t  *docTable
	s  *db.SettingsRepo
	mu sync.Mutex // routes read-modify-write
}

// NewNotifyStore returns a notify store over d.
func NewNotifyStore(d *db.DB) *NotifyStore {
	return &NotifyStore{t: newDocTable(d, db.TableNotificationTargets, "notification target", 0), s: d.Settings()}
}

// Load implements notify.Persister.
func (s *NotifyStore) Load(ctx context.Context) ([]notify.Target, []notify.Route, error) {
	docs, err := s.t.list(ctx, "", 0)
	if err != nil {
		return nil, nil, err
	}
	rs, err := s.routes(ctx)
	if err != nil {
		return nil, nil, err
	}
	return decodeAll[notify.Target](s.t.name, docs), rs, nil
}

// SaveTarget implements notify.Persister.
func (s *NotifyStore) SaveTarget(ctx context.Context, t notify.Target) error {
	return s.t.put(ctx, t.ID, t.Name, t.Enabled, t)
}

// DeleteTarget implements notify.Persister.
func (s *NotifyStore) DeleteTarget(ctx context.Context, id string) error {
	return s.t.del(ctx, id, true)
}

func (s *NotifyStore) routes(ctx context.Context) ([]notify.Route, error) {
	var rs []notify.Route
	if err := s.s.Get(ctx, KeyNotifyRoutes, &rs); err != nil && !db.IsNotFound(err) {
		return nil, err
	}
	return rs, nil
}

// SaveRoute implements notify.Persister (upsert by id, at most
// notify.MaxRoutes).
func (s *NotifyStore) SaveRoute(ctx context.Context, r notify.Route) error {
	if r.ID == "" {
		return contracts.Errf(contracts.ErrInvalid, "route id required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.routes(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(rs, func(x notify.Route) bool { return x.ID == r.ID })
	switch {
	case i >= 0:
		rs[i] = r
	case len(rs) >= notify.MaxRoutes:
		return contracts.Errf(contracts.ErrResourceLimit, "too many notification routes")
	default:
		rs = append(rs, r)
	}
	sort.Slice(rs, func(a, b int) bool { return rs[a].ID < rs[b].ID })
	return s.s.Set(ctx, KeyNotifyRoutes, rs)
}

// DeleteRoute implements notify.Persister.
func (s *NotifyStore) DeleteRoute(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.routes(ctx)
	if err != nil {
		return err
	}
	n := len(rs)
	rs = slices.DeleteFunc(rs, func(x notify.Route) bool { return x.ID == id })
	if len(rs) == n {
		return nil
	}
	return s.s.Set(ctx, KeyNotifyRoutes, rs)
}

// ---- scripts ----

// ScriptStore is a script.ScriptStore over db.TableScripts, mirroring
// script.MemStore: List sorted by name then id, NotFound on missing Get and
// Delete, ErrResourceLimit beyond script.MaxScripts.
type ScriptStore struct{ t *docTable }

// NewScriptStore returns a script store over d.
func NewScriptStore(d *db.DB) *ScriptStore {
	t := newDocTable(d, db.TableScripts, "script", script.MaxScripts)
	return &ScriptStore{t: t}
}

// List implements script.ScriptStore.
func (s *ScriptStore) List(ctx context.Context) ([]script.Script, error) {
	docs, err := s.t.list(ctx, "", 0)
	if err != nil {
		return nil, err
	}
	out := decodeAll[script.Script](s.t.name, docs)
	sort.Slice(out, func(i, j int) bool { return out[i].Name+out[i].ID < out[j].Name+out[j].ID })
	return out, nil
}

// Get implements script.ScriptStore.
func (s *ScriptStore) Get(ctx context.Context, id string) (script.Script, error) {
	d, err := s.t.get(ctx, id)
	if err != nil {
		return script.Script{}, err
	}
	var sc script.Script
	if err := d.Decode(&sc); err != nil {
		return script.Script{}, fmt.Errorf("dbstore: script %s: %w", id, err)
	}
	return sc, nil
}

// Put implements script.ScriptStore (create or replace by id).
func (s *ScriptStore) Put(ctx context.Context, sc script.Script) error {
	return s.t.put(ctx, sc.ID, sc.Name, true, sc)
}

// Delete implements script.ScriptStore.
func (s *ScriptStore) Delete(ctx context.Context, id string) error {
	return s.t.del(ctx, id, false)
}

// ---- transfer ----

// TransferStore is a transfer.ConfigStore over Settings key
// transfer.services. The interface has no context; calls use a bounded
// background context.
type TransferStore struct{ s *db.SettingsRepo }

// NewTransferStore returns a transfer config store over d.
func NewTransferStore(d *db.DB) *TransferStore { return &TransferStore{s: d.Settings()} }

// LoadServers implements transfer.ConfigStore (nil, nil when never saved).
func (s *TransferStore) LoadServers() ([]transfer.ServerConfig, error) {
	ctx, cancel := bgCtx()
	defer cancel()
	var out []transfer.ServerConfig
	if err := s.s.Get(ctx, KeyTransferServices, &out); err != nil {
		if db.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return out, nil
}

// SaveServers implements transfer.ConfigStore (replaces the whole set).
func (s *TransferStore) SaveServers(c []transfer.ServerConfig) error {
	if len(c) > MaxTransferServices {
		return contracts.Errf(contracts.ErrResourceLimit, "too many transfer services")
	}
	if c == nil {
		c = []transfer.ServerConfig{}
	}
	ctx, cancel := bgCtx()
	defer cancel()
	return s.s.Set(ctx, KeyTransferServices, c)
}

// ---- storage ----

// StorageStore persists storage targets, routes and retention policies in
// Settings keys storage.targets / storage.routes / storage.policies.
// storage.Manager has no persistence interface: load into storage.Config
// at startup (LoadInto) and save after changes (e.g. after SetPolicies).
type StorageStore struct{ s *db.SettingsRepo }

// NewStorageStore returns a storage settings store over d.
func NewStorageStore(d *db.DB) *StorageStore { return &StorageStore{s: d.Settings()} }

// LoadInto fills cfg.Targets/Routes/Policies from saved keys; keys never
// saved leave the corresponding cfg field unchanged.
func (s *StorageStore) LoadInto(ctx context.Context, cfg *storage.Config) error {
	if err := getIfSet(ctx, s.s, KeyStorageTargets, &cfg.Targets); err != nil {
		return err
	}
	if err := getIfSet(ctx, s.s, KeyStorageRoutes, &cfg.Routes); err != nil {
		return err
	}
	return getIfSet(ctx, s.s, KeyStoragePolicies, &cfg.Policies)
}

// getIfSet decodes key into out via a temporary so a missing key leaves out
// untouched.
func getIfSet[T any](ctx context.Context, r *db.SettingsRepo, key string, out *T) error {
	var v T
	err := r.Get(ctx, key, &v)
	if db.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("dbstore: %s: %w", key, err)
	}
	*out = v
	return nil
}

// SaveTargets stores the storage targets.
func (s *StorageStore) SaveTargets(ctx context.Context, ts []storage.Target) error {
	return saveList(ctx, s.s, KeyStorageTargets, ts)
}

// SaveRoutes stores the storage routes.
func (s *StorageStore) SaveRoutes(ctx context.Context, rs []storage.Route) error {
	return saveList(ctx, s.s, KeyStorageRoutes, rs)
}

// SavePolicies stores the retention policies (e.g. Manager.Policies()).
func (s *StorageStore) SavePolicies(ctx context.Context, ps []storage.Policy) error {
	return saveList(ctx, s.s, KeyStoragePolicies, ps)
}

func saveList[T any](ctx context.Context, r *db.SettingsRepo, key string, v []T) error {
	if len(v) > MaxStorageItems {
		return contracts.Errf(contracts.ErrResourceLimit, "too many "+strings.TrimPrefix(key, "storage."))
	}
	if v == nil {
		v = []T{}
	}
	return r.Set(ctx, key, v)
}
