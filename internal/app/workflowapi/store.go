package workflowapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/macro"
	"github.com/perrosenlind/consoleserver/internal/app/schedule"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/app/workflow/clock"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// Store defaults.
const (
	DefaultFlushInterval = 2 * time.Second
	DefaultMaxDirtyRuns  = 64
	DefaultMaxDocs       = 1000
	// DefaultMaxRunBytes bounds one persisted run (same as db's document
	// limit); larger runs have their step outputs replaced by a truncation
	// marker before they are written.
	DefaultMaxRunBytes = 1 << 20
)

// StoreOptions configures NewStores. Zero values take the defaults.
type StoreOptions struct {
	// FlushInterval is the coalescing window for non-terminal run updates
	// (default 2s). Terminal states and new runs are written immediately.
	FlushInterval time.Duration
	// MaxRuns bounds retained runs; the oldest finished runs beyond it are
	// pruned (default workflow.DefaultMaxRuns = 1000).
	MaxRuns int
	// MaxDirtyRuns bounds the in-memory write-behind map; when it is
	// exceeded everything is flushed synchronously (default 64).
	MaxDirtyRuns int
	// MaxRunBytes bounds one serialized run (default 1 MiB).
	MaxRunBytes int
	// MaxWorkflows / MaxMacros bound the number of stored definitions
	// (default 1000 each).
	MaxWorkflows int
	MaxMacros    int
	Clock        clock.Clock
	Logger       *slog.Logger
}

func (o *StoreOptions) defaults() {
	if o.FlushInterval <= 0 {
		o.FlushInterval = DefaultFlushInterval
	}
	if o.MaxRuns <= 0 {
		o.MaxRuns = workflow.DefaultMaxRuns
	}
	if o.MaxDirtyRuns <= 0 {
		o.MaxDirtyRuns = DefaultMaxDirtyRuns
	}
	if o.MaxRunBytes <= 0 {
		o.MaxRunBytes = DefaultMaxRunBytes
	}
	if o.MaxWorkflows <= 0 {
		o.MaxWorkflows = DefaultMaxDocs
	}
	if o.MaxMacros <= 0 {
		o.MaxMacros = DefaultMaxDocs
	}
	o.Clock = clock.Or(o.Clock)
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
}

// Stores bundles the DB-backed stores. Wire them into the engines:
//
//	workflow.Config{Store: s.Runs, Definitions: s.Workflows, Macros: s.Macros, ...}
//	schedule.Config{Store: s.Schedules, Trigger: NewScheduleTrigger(engine, s.Workflows), ...}
//
// Shutdown order: Engine.Close() first (it leaves interrupted runs in their
// last state), then Stores.Close(ctx) to flush coalesced run state.
type Stores struct {
	Workflows *WorkflowStore
	Macros    *MacroStore
	Schedules *ScheduleStore
	Runs      *RunStore
}

// NewStores opens the stores on d's document tables.
func NewStores(d *db.DB, opts StoreOptions) (*Stores, error) {
	if d == nil {
		return nil, errors.New("workflowapi: nil db")
	}
	opts.defaults()
	wf, err := newDocTable(d, db.TableWorkflows)
	if err != nil {
		return nil, err
	}
	mc, err := newDocTable(d, db.TableMacros)
	if err != nil {
		return nil, err
	}
	sc, err := newDocTable(d, db.TableSchedules)
	if err != nil {
		return nil, err
	}
	runs, err := newRunStore(context.Background(), d, opts)
	if err != nil {
		return nil, err
	}
	return &Stores{
		Workflows: &WorkflowStore{t: wf, max: opts.MaxWorkflows},
		Macros:    &MacroStore{t: mc, max: opts.MaxMacros},
		Schedules: &ScheduleStore{t: sc},
		Runs:      runs,
	}, nil
}

// Close flushes pending run state.
func (s *Stores) Close(ctx context.Context) error { return s.Runs.Close(ctx) }

// docTable wraps a document table with id-preserving inserts and upserts
// (db.DocRepo.Create always assigns its own ULID).
type docTable struct {
	d     *db.DB
	repo  *db.DocRepo
	table string
}

func newDocTable(d *db.DB, table string) (docTable, error) {
	r, err := d.Docs(table)
	if err != nil {
		return docTable{}, err
	}
	return docTable{d: d, repo: r, table: table}, nil
}

const docInsert = " (id, name, body, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)"

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// insert creates a row with a caller-chosen id; conflict if it exists.
func (t docTable) insert(ctx context.Context, id, name string, body []byte, enabled bool, created time.Time) error {
	now := db.EncodeTime(time.Now())
	res, err := t.d.ExecContext(ctx, t.d.Rebind("INSERT INTO "+t.table+docInsert+" ON CONFLICT (id) DO NOTHING"),
		id, nameOr(name, id), string(body), b2i(enabled), db.EncodeTime(created), now)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return contracts.Errf(contracts.ErrConflict, fmt.Sprintf("%s %q already exists", strings.TrimSuffix(t.table, "s"), id))
	}
	return nil
}

// upsert writes a row, keeping created_at of an existing one.
func (t docTable) upsert(ctx context.Context, id, name string, body []byte, enabled bool, created time.Time) error {
	if created.IsZero() {
		created = time.Now()
	}
	_, err := t.d.ExecContext(ctx, t.d.Rebind("INSERT INTO "+t.table+docInsert+
		" ON CONFLICT (id) DO UPDATE SET name = excluded.name, body = excluded.body, enabled = excluded.enabled, updated_at = excluded.updated_at"),
		id, nameOr(name, id), string(body), b2i(enabled), db.EncodeTime(created), db.EncodeTime(time.Now()))
	return err
}

func (t docTable) count(ctx context.Context) (int, error) {
	var n int
	err := t.d.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+t.table).Scan(&n)
	return n, err
}

// all returns every row in id order, at most limit rows.
func (t docTable) all(ctx context.Context, limit int) ([]db.Doc, error) {
	var out []db.Doc
	cursor := ""
	for len(out) < limit {
		p, err := t.repo.List(ctx, db.DocListOptions{ListOptions: db.ListOptions{Cursor: cursor, Limit: min(1000, limit-len(out))}})
		if err != nil {
			return nil, err
		}
		out = append(out, p.Items...)
		if p.NextCursor == "" {
			break
		}
		cursor = p.NextCursor
	}
	return out, nil
}

func nameOr(name, id string) string {
	if strings.TrimSpace(name) == "" {
		return id
	}
	return name
}

// idPattern matches workflow/macro ids (same rule as workflow definitions:
// they must start with a letter).
var idPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)

// reservedWorkflowIDs collide with literal routes under /workflows/.
var reservedWorkflowIDs = []string{"schema", "validate"}

func newDocID(prefix string) string { return prefix + strings.ToLower(db.NewID()) }

// lookup resolves "name:<name>" path ids.
func (t docTable) lookup(ctx context.Context, id string) (db.Doc, error) {
	if n, ok := strings.CutPrefix(id, "name:"); ok {
		return t.repo.GetByName(ctx, n)
	}
	return t.repo.Get(ctx, id)
}

// ---------------------------------------------------------------------------
// Workflows

// WorkflowRecord is a stored workflow definition with its metadata.
type WorkflowRecord struct {
	Definition *workflow.Definition
	Enabled    bool
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// WorkflowStore persists workflow definitions (table workflows). It
// implements workflow.DefinitionStore for sub_workflow lookups.
type WorkflowStore struct {
	t   docTable
	max int
}

var _ workflow.DefinitionStore = (*WorkflowStore)(nil)

func decodeWorkflow(d db.Doc) (WorkflowRecord, error) {
	var def workflow.Definition
	if err := d.Decode(&def); err != nil {
		return WorkflowRecord{}, fmt.Errorf("decode workflow %s: %w", d.ID, err)
	}
	def.ID = d.ID
	return WorkflowRecord{Definition: &def, Enabled: d.Enabled, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt}, nil
}

// Get returns a workflow by id or "name:<name>".
func (s *WorkflowStore) Get(ctx context.Context, id string) (WorkflowRecord, error) {
	d, err := s.t.lookup(ctx, id)
	if err != nil {
		return WorkflowRecord{}, err
	}
	return decodeWorkflow(d)
}

// GetDefinition implements workflow.DefinitionStore.
func (s *WorkflowStore) GetDefinition(ctx context.Context, id string) (*workflow.Definition, error) {
	r, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	return r.Definition, nil
}

// List returns all workflows in id order (bounded by MaxWorkflows).
func (s *WorkflowStore) List(ctx context.Context) ([]WorkflowRecord, error) {
	docs, err := s.t.all(ctx, s.max)
	if err != nil {
		return nil, err
	}
	out := make([]WorkflowRecord, 0, len(docs))
	for _, d := range docs {
		r, err := decodeWorkflow(d)
		if err != nil {
			continue // skip corrupt rows rather than failing the list
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b WorkflowRecord) int { return strings.Compare(a.Definition.ID, b.Definition.ID) })
	return out, nil
}

// Create stores a new definition; def.ID must be set and unused.
func (s *WorkflowStore) Create(ctx context.Context, def *workflow.Definition, enabled bool) (WorkflowRecord, error) {
	if !idPattern.MatchString(def.ID) || slices.Contains(reservedWorkflowIDs, def.ID) {
		return WorkflowRecord{}, contracts.Errf(contracts.ErrInvalid, "bad workflow id")
	}
	n, err := s.t.count(ctx)
	if err != nil {
		return WorkflowRecord{}, err
	}
	if n >= s.max {
		return WorkflowRecord{}, contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("at most %d workflows", s.max))
	}
	b, err := json.Marshal(def)
	if err != nil {
		return WorkflowRecord{}, err
	}
	if err := s.t.insert(ctx, def.ID, def.Name, b, enabled, time.Now()); err != nil {
		return WorkflowRecord{}, err
	}
	return s.Get(ctx, def.ID)
}

// Update replaces an existing definition.
func (s *WorkflowStore) Update(ctx context.Context, def *workflow.Definition, enabled bool) (WorkflowRecord, error) {
	b, err := json.Marshal(def)
	if err != nil {
		return WorkflowRecord{}, err
	}
	d, err := s.t.repo.Update(ctx, def.ID, nameOr(def.Name, def.ID), json.RawMessage(b), enabled)
	if err != nil {
		return WorkflowRecord{}, err
	}
	return decodeWorkflow(d)
}

// Delete removes a workflow.
func (s *WorkflowStore) Delete(ctx context.Context, id string) error { return s.t.repo.Delete(ctx, id) }

// ---------------------------------------------------------------------------
// Macros

// MacroRecord is a stored macro with its metadata.
type MacroRecord struct {
	Macro     *macro.Macro
	Enabled   bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

// MacroStore persists macros (table macros). It implements macro.Library.
type MacroStore struct {
	t   docTable
	max int
}

var _ macro.Library = (*MacroStore)(nil)

func decodeMacro(d db.Doc) (MacroRecord, error) {
	var m macro.Macro
	if err := d.Decode(&m); err != nil {
		return MacroRecord{}, fmt.Errorf("decode macro %s: %w", d.ID, err)
	}
	m.ID = d.ID
	return MacroRecord{Macro: &m, Enabled: d.Enabled, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt}, nil
}

// Get returns a macro by id or "name:<name>".
func (s *MacroStore) Get(ctx context.Context, id string) (MacroRecord, error) {
	d, err := s.t.lookup(ctx, id)
	if err != nil {
		return MacroRecord{}, err
	}
	return decodeMacro(d)
}

// GetMacro implements macro.Library.
func (s *MacroStore) GetMacro(ctx context.Context, id string) (*macro.Macro, error) {
	r, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	return r.Macro, nil
}

// List returns all macros in id order (bounded by MaxMacros).
func (s *MacroStore) List(ctx context.Context) ([]MacroRecord, error) {
	docs, err := s.t.all(ctx, s.max)
	if err != nil {
		return nil, err
	}
	out := make([]MacroRecord, 0, len(docs))
	for _, d := range docs {
		r, err := decodeMacro(d)
		if err != nil {
			continue
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b MacroRecord) int { return strings.Compare(a.Macro.ID, b.Macro.ID) })
	return out, nil
}

// Create stores a new macro; m.ID must be set and unused.
func (s *MacroStore) Create(ctx context.Context, m *macro.Macro, enabled bool) (MacroRecord, error) {
	if !idPattern.MatchString(m.ID) {
		return MacroRecord{}, contracts.Errf(contracts.ErrInvalid, "bad macro id")
	}
	n, err := s.t.count(ctx)
	if err != nil {
		return MacroRecord{}, err
	}
	if n >= s.max {
		return MacroRecord{}, contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("at most %d macros", s.max))
	}
	b, err := json.Marshal(m)
	if err != nil {
		return MacroRecord{}, err
	}
	if err := s.t.insert(ctx, m.ID, m.Name, b, enabled, time.Now()); err != nil {
		return MacroRecord{}, err
	}
	return s.Get(ctx, m.ID)
}

// Update replaces an existing macro.
func (s *MacroStore) Update(ctx context.Context, m *macro.Macro, enabled bool) (MacroRecord, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return MacroRecord{}, err
	}
	d, err := s.t.repo.Update(ctx, m.ID, nameOr(m.Name, m.ID), json.RawMessage(b), enabled)
	if err != nil {
		return MacroRecord{}, err
	}
	return decodeMacro(d)
}

// Delete removes a macro.
func (s *MacroStore) Delete(ctx context.Context, id string) error { return s.t.repo.Delete(ctx, id) }

// ---------------------------------------------------------------------------
// Schedules

// maxSchedules bounds ListSchedules (matches the scheduler's default cap).
const maxSchedules = 10000

// ScheduleStore persists schedules (table schedules); it implements
// schedule.Store.
type ScheduleStore struct{ t docTable }

var _ schedule.Store = (*ScheduleStore)(nil)

// ListSchedules implements schedule.Store.
func (s *ScheduleStore) ListSchedules(ctx context.Context) ([]schedule.Schedule, error) {
	docs, err := s.t.all(ctx, maxSchedules)
	if err != nil {
		return nil, err
	}
	out := make([]schedule.Schedule, 0, len(docs))
	for _, d := range docs {
		var sc schedule.Schedule
		if err := d.Decode(&sc); err != nil {
			continue
		}
		sc.ID = d.ID
		out = append(out, sc)
	}
	return out, nil
}

// SaveSchedule implements schedule.Store (upsert).
func (s *ScheduleStore) SaveSchedule(ctx context.Context, sc schedule.Schedule) error {
	if sc.ID == "" {
		return contracts.Errf(contracts.ErrInvalid, "schedule id required")
	}
	b, err := json.Marshal(sc)
	if err != nil {
		return err
	}
	return s.t.upsert(ctx, sc.ID, sc.Name, b, sc.Enabled, sc.CreatedAt)
}

// DeleteSchedule implements schedule.Store; unknown ids are not an error.
func (s *ScheduleStore) DeleteSchedule(ctx context.Context, id string) error {
	if err := s.t.repo.Delete(ctx, id); err != nil && !db.IsNotFound(err) {
		return err
	}
	return nil
}
