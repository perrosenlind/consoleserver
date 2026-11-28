package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Document tables (id, name, JSON body, enabled, timestamps).
const (
	TableSSHProfiles         = "ssh_profiles"
	TableTelnetProfiles      = "telnet_profiles"
	TableWorkspaces          = "workspaces"
	TableRiskRules           = "risk_rules"
	TableRedactionRules      = "redaction_rules"
	TableApprovals           = "approvals"
	TableMacros              = "macros"
	TableWorkflows           = "workflows"
	TableWorkflowRuns        = "workflow_runs"
	TableSchedules           = "schedules"
	TableTriggers            = "triggers"
	TableScripts             = "scripts"
	TableNotificationTargets = "notification_targets"
	TablePlugins             = "plugins"
	TableMaintenanceWindows  = "maintenance_windows"
)

// DocTables lists every document table.
var DocTables = []string{
	TableSSHProfiles, TableTelnetProfiles, TableWorkspaces, TableRiskRules, TableRedactionRules, TableApprovals,
	TableMacros, TableWorkflows, TableWorkflowRuns, TableSchedules, TableTriggers, TableScripts,
	TableNotificationTargets, TablePlugins, TableMaintenanceWindows,
}

// secretTables only accept secret references in their bodies.
var secretTables = []string{TableSSHProfiles, TableTelnetProfiles, TableNotificationTargets}

// secretKeys are JSON keys that must not carry values in secretTables; use
// a "<name>_ref" key pointing at the vault instead.
var secretKeys = []string{"password", "passphrase", "private_key", "privatekey", "secret", "token", "api_key", "apikey"}

// maxDocBody bounds a document's JSON size.
const maxDocBody = 1 << 20

// Doc is a generic JSON document row.
type Doc struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Body      json.RawMessage `json:"body"`
	Enabled   bool            `json:"enabled"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// Decode unmarshals the body into v.
func (d Doc) Decode(v any) error { return json.Unmarshal(d.Body, v) }

// DocRepo is a repository over one document table.
type DocRepo struct {
	c     conn
	table string
}

// Docs returns the repository for a document table.
func (d *DB) Docs(table string) (*DocRepo, error) {
	if !slices.Contains(DocTables, table) {
		return nil, fmt.Errorf("db: %q is not a document table", table)
	}
	return &DocRepo{c: d.conn(), table: table}, nil
}

// MustDocs is Docs for compile-time-known table names; it panics otherwise.
func (d *DB) MustDocs(table string) *DocRepo {
	r, err := d.Docs(table)
	if err != nil {
		panic(err)
	}
	return r
}

func (r *DocRepo) encode(body any) (string, error) {
	var b []byte
	switch v := body.(type) {
	case nil:
		b = []byte("{}")
	case json.RawMessage:
		if !json.Valid(v) {
			return "", contracts.Errf(contracts.ErrInvalid, "body is not valid JSON")
		}
		b = v
	default:
		var err error
		if b, err = json.Marshal(v); err != nil {
			return "", contracts.Errf(contracts.ErrInvalid, "body: "+err.Error())
		}
	}
	if len(b) > maxDocBody {
		return "", contracts.Errf(contracts.ErrResourceLimit, "body larger than 1 MiB")
	}
	if slices.Contains(secretTables, r.table) {
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			return "", contracts.Errf(contracts.ErrInvalid, "body is not valid JSON")
		}
		if k := findSecret(v); k != "" {
			return "", contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("%s must not contain secret value %q; store it in the vault and use %q", r.table, k, k+"_ref"))
		}
	}
	return string(b), nil
}

// findSecret returns the first secret-looking key holding a non-empty value.
func findSecret(v any) string {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if slices.Contains(secretKeys, strings.ToLower(k)) {
				if s, ok := val.(string); !ok || s != "" {
					return k
				}
			}
			if k2 := findSecret(val); k2 != "" {
				return k2
			}
		}
	case []any:
		for _, e := range t {
			if k := findSecret(e); k != "" {
				return k
			}
		}
	}
	return ""
}

const docCols = "id, name, body, enabled, created_at, updated_at"

func scanDoc(s scanner) (Doc, error) {
	var d Doc
	var body, ca, ua string
	var en int
	if err := s.Scan(&d.ID, &d.Name, &body, &en, &ca, &ua); err != nil {
		return d, err
	}
	d.Body, d.Enabled = json.RawMessage(body), en != 0
	var err error
	if d.CreatedAt, err = DecodeTime(ca); err != nil {
		return d, err
	}
	d.UpdatedAt, err = DecodeTime(ua)
	return d, err
}

// Create inserts a document. body may be any JSON-marshalable value or a
// json.RawMessage.
func (r *DocRepo) Create(ctx context.Context, name string, body any, enabled bool) (Doc, error) {
	if err := validName(r.table, name); err != nil {
		return Doc{}, err
	}
	b, err := r.encode(body)
	if err != nil {
		return Doc{}, err
	}
	t := now()
	d := Doc{ID: NewID(), Name: name, Body: json.RawMessage(b), Enabled: enabled, CreatedAt: t, UpdatedAt: t}
	_, err = r.c.exec(ctx, "INSERT INTO "+r.table+" ("+docCols+") VALUES (?, ?, ?, ?, ?, ?)",
		d.ID, d.Name, b, b2i(enabled), EncodeTime(t), EncodeTime(t))
	return d, mapErr(r.table, err)
}

// Get returns a document by id.
func (r *DocRepo) Get(ctx context.Context, id string) (Doc, error) {
	d, err := scanDoc(r.c.queryRow(ctx, "SELECT "+docCols+" FROM "+r.table+" WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return d, notFound(r.table, id)
	}
	return d, err
}

// GetByName returns the oldest document with the given name.
func (r *DocRepo) GetByName(ctx context.Context, name string) (Doc, error) {
	d, err := scanDoc(r.c.queryRow(ctx, "SELECT "+docCols+" FROM "+r.table+" WHERE name = ? ORDER BY id LIMIT 1", name))
	if errors.Is(err, sql.ErrNoRows) {
		return d, notFound(r.table, name)
	}
	return d, err
}

// DocListOptions filters List.
type DocListOptions struct {
	ListOptions
	EnabledOnly bool
}

// List returns a page of documents in id (creation) order.
func (r *DocRepo) List(ctx context.Context, o DocListOptions) (contracts.Page[Doc], error) {
	limit := clampLimit(o.Limit, 100, 1000)
	q := "SELECT " + docCols + " FROM " + r.table + " WHERE id > ?"
	if o.EnabledOnly {
		q += " AND enabled = 1"
	}
	page := contracts.Page[Doc]{Items: []Doc{}}
	rows, err := r.c.query(ctx, q+" ORDER BY id LIMIT ?", o.Cursor, limit)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		d, err := scanDoc(rows)
		if err != nil {
			return page, err
		}
		page.Items = append(page.Items, d)
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	if len(page.Items) == limit {
		page.NextCursor = page.Items[len(page.Items)-1].ID
	}
	return page, nil
}

// Update replaces name, body and enabled.
func (r *DocRepo) Update(ctx context.Context, id, name string, body any, enabled bool) (Doc, error) {
	if err := validName(r.table, name); err != nil {
		return Doc{}, err
	}
	b, err := r.encode(body)
	if err != nil {
		return Doc{}, err
	}
	res, err := r.c.exec(ctx, "UPDATE "+r.table+" SET name = ?, body = ?, enabled = ?, updated_at = ? WHERE id = ?",
		name, b, b2i(enabled), EncodeTime(now()), id)
	if err != nil {
		return Doc{}, mapErr(r.table, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Doc{}, notFound(r.table, id)
	}
	return r.Get(ctx, id)
}

// SetEnabled toggles a document.
func (r *DocRepo) SetEnabled(ctx context.Context, id string, enabled bool) error {
	res, err := r.c.exec(ctx, "UPDATE "+r.table+" SET enabled = ?, updated_at = ? WHERE id = ?", b2i(enabled), EncodeTime(now()), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return notFound(r.table, id)
	}
	return nil
}

// Delete removes a document.
func (r *DocRepo) Delete(ctx context.Context, id string) error {
	return deleteByID(ctx, r.c, r.table, r.table, id)
}
