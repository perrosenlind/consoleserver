package wiring

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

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
	Name    string          `json:"name"`
	Body    json.RawMessage `json:"body"`
	Enabled bool            `json:"enabled"`
}

type docSection struct {
	name string
	repo *db.DocRepo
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
		rows = append(rows, docRow{Name: d.Name, Body: d.Body, Enabled: d.Enabled})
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
	seen := map[string]bool{}
	for i, r := range rows {
		if strings.TrimSpace(r.Name) == "" {
			return fmt.Errorf("%s[%d]: name required", s.name, i)
		}
		if seen[r.Name] {
			return fmt.Errorf("%s: duplicate name %q", s.name, r.Name)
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
	keep := map[string]bool{}
	for _, r := range rows {
		keep[r.Name] = true
		body := r.Body
		if len(body) == 0 {
			body = json.RawMessage(`{}`)
		}
		cur, err := s.repo.GetByName(ctx, r.Name)
		switch {
		case err == nil:
			if _, err := s.repo.Update(ctx, cur.ID, r.Name, body, r.Enabled); err != nil {
				return err
			}
		case db.IsNotFound(err):
			if _, err := s.repo.Create(ctx, r.Name, body, r.Enabled); err != nil {
				return err
			}
		default:
			return err
		}
	}
	if mode != backup.ModeReplace {
		return nil
	}
	docs, err := s.all(ctx)
	if err != nil {
		return err
	}
	for _, d := range docs {
		if !keep[d.Name] {
			if err := s.repo.Delete(ctx, d.ID); err != nil && !db.IsNotFound(err) {
				return err
			}
		}
	}
	return nil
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
			if _, ok := m[k]; !ok && !excludedSetting(k) {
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

// newBackupRegistry registers the DB-backed sections.
func newBackupRegistry(d *db.DB) (*backup.Registry, error) {
	reg := backup.NewRegistry()
	for name, table := range docSectionTables {
		repo, err := d.Docs(table)
		if err != nil {
			return nil, err
		}
		if err := reg.Register(docSection{name: name, repo: repo}); err != nil {
			return nil, err
		}
	}
	if err := reg.Register(settingsSection{repo: d.Settings()}); err != nil {
		return nil, err
	}
	return reg, nil
}
