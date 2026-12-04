package wiring

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/auth"
	"github.com/perrosenlind/consoleserver/internal/app/backup"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// Backup sections over the shared database. Document tables export their
// rows by name; import upserts by name (merge) or also deletes rows not in
// the backup (replace). Settings export every key except those carrying
// secret material or per-host state.

// maxSectionRows bounds one exported section.
const maxSectionRows = 10000

// docSectionTables maps standard section names to document tables.
var docSectionTables = map[string]string{
	"profiles":            db.TableSSHProfiles, // telnet profiles: "profiles_telnet"
	"profiles_telnet":     db.TableTelnetProfiles,
	"workspaces":          db.TableWorkspaces,
	"risk_rules":          db.TableRiskRules,
	"redaction_rules":     db.TableRedactionRules,
	"macros":              db.TableMacros,
	"workflows":           db.TableWorkflows,
	"schedules":           db.TableSchedules,
	"triggers":            db.TableTriggers,
	"scripts":             db.TableScripts,
	"notifications":       db.TableNotificationTargets,
	"plugins":             db.TablePlugins,
	"maintenance_windows": db.TableMaintenanceWindows,
}

type docRow struct {
	// ID is preserved on import: workflows, schedules, workspaces,
	// triggers and scripts reference each other by row id.
	ID      string          `json:"id,omitempty"`
	Name    string          `json:"name"`
	Body    json.RawMessage `json:"body"`
	Enabled bool            `json:"enabled"`
}

type docSection struct {
	name  string
	table string
	repo  *db.DocRepo
	d     *db.DB
	// after runs once a non-dry-run import of this section succeeded
	// (policy tables: rebuild the engine and reload the broker).
	after func(ctx context.Context)
}

// policyTables are reloaded live after a restore; other sections take
// effect at the next start.
var policyTables = map[string]bool{db.TableRiskRules: true, db.TableRedactionRules: true, db.TableMaintenanceWindows: true}

// derived reports rows the app materializes itself (vendor/plugin risk
// rules): they are neither exported nor imported.
func (s docSection) derived(body json.RawMessage) bool {
	if s.table != db.TableRiskRules || len(body) == 0 {
		return false
	}
	var b struct {
		Origin string `json:"origin"`
	}
	_ = json.Unmarshal(body, &b)
	return b.Origin != "" && b.Origin != "user"
}

func (s docSection) Name() string { return s.name }

func (s docSection) all(ctx context.Context) ([]db.Doc, error) {
	var out []db.Doc
	o := db.DocListOptions{ListOptions: db.ListOptions{Limit: 1000}}
	for {
		p, err := s.repo.List(ctx, o)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Items...)
		if len(out) > maxSectionRows {
			return nil, contracts.Errf(contracts.ErrResourceLimit, s.name+": too many rows to export")
		}
		if p.NextCursor == "" || len(p.Items) == 0 {
			return out, nil
		}
		o.Cursor = p.NextCursor
	}
}

func (s docSection) Export(ctx context.Context) (json.RawMessage, error) {
	docs, err := s.all(ctx)
	if err != nil {
		return nil, err
	}
	rows := make([]docRow, 0, len(docs))
	for _, d := range docs {
		if s.derived(d.Body) {
			continue
		}
		rows = append(rows, docRow{ID: d.ID, Name: d.Name, Body: d.Body, Enabled: d.Enabled})
	}
	return json.Marshal(rows)
}

func (s docSection) Validate(data json.RawMessage) error {
	var rows []docRow
	if err := json.Unmarshal(data, &rows); err != nil {
		return fmt.Errorf("%s: %w", s.name, err)
	}
	if len(rows) > maxSectionRows {
		return fmt.Errorf("%s: too many rows", s.name)
	}
	seen, seenID := map[string]bool{}, map[string]bool{}
	for i, r := range rows {
		if strings.TrimSpace(r.Name) == "" {
			return fmt.Errorf("%s[%d]: name required", s.name, i)
		}
		if r.ID == "" && seen[r.Name] {
			return fmt.Errorf("%s: duplicate name %q", s.name, r.Name)
		}
		if r.ID != "" {
			if seenID[r.ID] || len(r.ID) > 128 {
				return fmt.Errorf("%s[%d]: duplicate or invalid id", s.name, i)
			}
			seenID[r.ID] = true
		}
		seen[r.Name] = true
		if len(r.Body) > 0 && !json.Valid(r.Body) {
			return fmt.Errorf("%s[%d]: invalid body", s.name, i)
		}
	}
	return nil
}

func (s docSection) Import(ctx context.Context, data json.RawMessage, mode backup.Mode) error {
	if err := s.Validate(data); err != nil {
		return err
	}
	var rows []docRow
	_ = json.Unmarshal(data, &rows)
	keepID, keepName := map[string]bool{}, map[string]bool{}
	for _, r := range rows {
		body := r.Body
		if len(body) == 0 {
			body = json.RawMessage(`{}`)
		}
		if s.derived(body) {
			continue
		}
		keepName[r.Name] = true
		if r.ID != "" {
			keepID[r.ID] = true
			if err := s.upsert(ctx, r.ID, r.Name, body, r.Enabled); err != nil {
				return err
			}
			continue
		}
		cur, err := s.repo.GetByName(ctx, r.Name)
		switch {
		case err == nil:
			keepID[cur.ID] = true
			if _, err := s.repo.Update(ctx, cur.ID, r.Name, body, r.Enabled); err != nil {
				return err
			}
		case db.IsNotFound(err):
			d, err := s.repo.Create(ctx, r.Name, body, r.Enabled)
			if err != nil {
				return err
			}
			keepID[d.ID] = true
		default:
			return err
		}
	}
	if mode != backup.ModeReplace {
		s.done(ctx)
		return nil
	}
	defer s.done(ctx)
	docs, err := s.all(ctx)
	if err != nil {
		return err
	}
	for _, d := range docs {
		if !keepID[d.ID] && !s.derived(d.Body) {
			if err := s.repo.Delete(ctx, d.ID); err != nil && !db.IsNotFound(err) {
				return err
			}
		}
	}
	return nil
}

func (s docSection) done(ctx context.Context) {
	if s.after != nil {
		s.after(ctx)
	}
}

// upsert writes a row with a preserved id. Update first, so the db layer's
// body checks (size, secret keys) always run; a missing row is inserted.
func (s docSection) upsert(ctx context.Context, id, name string, body json.RawMessage, enabled bool) error {
	if _, err := s.repo.Update(ctx, id, name, body, enabled); err == nil || !db.IsNotFound(err) {
		return err
	}
	if s.d == nil {
		return contracts.Errf(contracts.ErrUnavailable, "backup: no database handle")
	}
	en := 0
	if enabled {
		en = 1
	}
	ts := db.EncodeTime(contracts.Now())
	_, err := s.d.ExecContext(ctx, s.d.Rebind("INSERT INTO "+s.table+
		" (id, name, body, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)"), id, name, string(body), en, ts, ts)
	return err
}

// settingsSection exports the key/value settings table.
type settingsSection struct{ repo *db.SettingsRepo }

// settingsExcluded are key prefixes never exported (uploaded TLS material
// references and per-host state).
var settingsExcluded = []string{"app.tls.", "app.listeners"}

func (settingsSection) Name() string { return "settings" }

func excludedSetting(k string) bool {
	for _, p := range settingsExcluded {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

func (s settingsSection) Export(ctx context.Context) (json.RawMessage, error) {
	all, err := s.repo.All(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]json.RawMessage{}
	for k, v := range all {
		if !excludedSetting(k) {
			out[k] = v
		}
	}
	return json.Marshal(out)
}

func (settingsSection) Validate(data json.RawMessage) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	if len(m) > maxSectionRows {
		return fmt.Errorf("settings: too many keys")
	}
	return nil
}

func (s settingsSection) Import(ctx context.Context, data json.RawMessage, mode backup.Mode) error {
	if err := s.Validate(data); err != nil {
		return err
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(data, &m)
	for k, v := range m {
		if excludedSetting(k) {
			continue
		}
		if err := s.repo.Set(ctx, k, v); err != nil {
			return err
		}
	}
	if mode == backup.ModeReplace {
		all, err := s.repo.All(ctx)
		if err != nil {
			return err
		}
		for k := range all {
			// auth.* keys (passkey RP, second-factor policy) survive a
			// replace with an archive that predates them.
			if _, ok := m[k]; !ok && !excludedSetting(k) && !strings.HasPrefix(k, "auth.") {
				if err := s.repo.Delete(ctx, k); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// bestEffortTx is the backup Transactor: the document repos do not take a
// transaction from the context, so a restore applies section by section.
// Validation of every section happens before the first Import.
type bestEffortTx struct{}

func (bestEffortTx) Begin(ctx context.Context) (context.Context, backup.Tx, error) {
	return ctx, bestEffortTx{}, nil
}
func (bestEffortTx) Commit() error   { return nil }
func (bestEffortTx) Rollback() error { return nil }

// newBackupRegistry registers the DB-backed sections. policyChanged (may
// be nil) runs after a restore touched a policy table.
func newBackupRegistry(d *db.DB, policyChanged func(ctx context.Context)) (*backup.Registry, error) {
	reg := backup.NewRegistry()
	for name, table := range docSectionTables {
		repo, err := d.Docs(table)
		if err != nil {
			return nil, err
		}
		sec := docSection{name: name, table: table, repo: repo, d: d}
		if policyTables[table] {
			sec.after = policyChanged
		}
		if err := reg.Register(sec); err != nil {
			return nil, err
		}
	}
	if err := reg.Register(settingsSection{repo: d.Settings()}); err != nil {
		return nil, err
	}
	// Users, passkeys and API tokens (hashes only); sessions are never
	// backed up. An archive without this section leaves users untouched.
	if err := reg.Register(auth.BackupSection{Store: auth.NewStore(d)}); err != nil {
		return nil, err
	}
	return reg, nil
}
