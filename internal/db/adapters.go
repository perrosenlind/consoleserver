package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// maxList bounds unpaginated list queries.
const maxList = 10000

// AdapterRepo stores serial adapters. Field ownership (docs/02 §4): the broker
// writes presence (MarkPresent/MarkAbsent), the app writes user-configured
// fields (UpdateConfig).
type AdapterRepo struct{ c conn }

// Adapters returns the adapter repository.
func (d *DB) Adapters() *AdapterRepo { return &AdapterRepo{d.conn()} }

const adapterCols = `id, name, identity_key, vendor_id, product_id, serial_number, manufacturer, product,
usb_interface, usb_path, driver, configured, state, dev_node, settings, background_logging, device_id,
first_seen, last_seen, reconnect_count`

type scanner interface{ Scan(dest ...any) error }

func scanAdapter(s scanner) (contracts.Adapter, error) {
	var (
		a                 contracts.Adapter
		name, dev         sql.NullString
		configured, bglog int
		settings, fs, ls  string
		state             string
	)
	err := s.Scan(&a.ID, &name, &a.Identity.Key, &a.Identity.VendorID, &a.Identity.ProductID, &a.Identity.SerialNumber,
		&a.Identity.Manufacturer, &a.Identity.Product, &a.Identity.Interface, &a.Identity.USBPath, &a.Identity.Driver,
		&configured, &state, &a.DevNode, &settings, &bglog, &dev, &fs, &ls, &a.ReconnectCount)
	if err != nil {
		return a, err
	}
	a.Name, a.DeviceID = name.String, dev.String
	a.Configured, a.BackgroundLog = configured != 0, bglog != 0
	a.State = contracts.AdapterState(state)
	if err := json.Unmarshal([]byte(settings), &a.Settings); err != nil {
		return a, err
	}
	if a.FirstSeen, err = DecodeTime(fs); err != nil {
		return a, err
	}
	a.LastSeen, err = DecodeTime(ls)
	return a, err
}

func (r *AdapterRepo) one(ctx context.Context, where, arg string) (contracts.Adapter, error) {
	a, err := scanAdapter(r.c.queryRow(ctx, "SELECT "+adapterCols+" FROM adapters WHERE "+where+" = ?", arg))
	if errors.Is(err, sql.ErrNoRows) {
		return a, notFound("adapter", arg)
	}
	return a, err
}

// Get returns an adapter by id.
func (r *AdapterRepo) Get(ctx context.Context, id string) (contracts.Adapter, error) {
	return r.one(ctx, "id", id)
}

// GetByKey returns an adapter by identity key.
func (r *AdapterRepo) GetByKey(ctx context.Context, key string) (contracts.Adapter, error) {
	return r.one(ctx, "identity_key", key)
}

// AdapterFilter filters List.
type AdapterFilter struct {
	Configured *bool
	DeviceID   string
}

// List returns adapters ordered by name (unnamed last) then first_seen.
func (r *AdapterRepo) List(ctx context.Context, f AdapterFilter) ([]contracts.Adapter, error) {
	q := "SELECT " + adapterCols + " FROM adapters WHERE 1=1"
	var args []any
	if f.Configured != nil {
		q += " AND configured = ?"
		args = append(args, b2i(*f.Configured))
	}
	if f.DeviceID != "" {
		q += " AND device_id = ?"
		args = append(args, f.DeviceID)
	}
	q += " ORDER BY CASE WHEN name IS NULL THEN 1 ELSE 0 END, name, first_seen LIMIT ?"
	args = append(args, maxList)
	rows, err := r.c.query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []contracts.Adapter{}
	for rows.Next() {
		a, err := scanAdapter(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Create inserts an adapter. Empty ID is assigned; zero FirstSeen/LastSeen
// default to now; empty State defaults to absent.
func (r *AdapterRepo) Create(ctx context.Context, a *contracts.Adapter) error {
	if strings.TrimSpace(a.Identity.Key) == "" {
		return contracts.Errf(contracts.ErrInvalid, "adapter identity key required")
	}
	t := now()
	if a.ID == "" {
		a.ID = NewID()
	}
	if a.FirstSeen.IsZero() {
		a.FirstSeen = t
	}
	if a.LastSeen.IsZero() {
		a.LastSeen = a.FirstSeen
	}
	if a.State == "" {
		a.State = contracts.AdapterAbsent
	}
	settings, err := json.Marshal(a.Settings)
	if err != nil {
		return err
	}
	id := a.Identity
	_, err = r.c.exec(ctx, `INSERT INTO adapters (`+adapterCols+`, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, nullStr(a.Name), id.Key, id.VendorID, id.ProductID, id.SerialNumber, id.Manufacturer, id.Product,
		id.Interface, id.USBPath, id.Driver, b2i(a.Configured), string(a.State), a.DevNode, string(settings),
		b2i(a.BackgroundLog), nullStr(a.DeviceID), EncodeTime(a.FirstSeen), EncodeTime(a.LastSeen), a.ReconnectCount,
		EncodeTime(t), EncodeTime(t))
	return mapErr("adapter", err)
}

// AdapterConfig holds the user-configured fields; nil pointers are left
// unchanged. An empty Name or DeviceID clears the value.
type AdapterConfig struct {
	Name          *string                   `json:"name,omitempty"`
	Settings      *contracts.SerialSettings `json:"settings,omitempty"`
	BackgroundLog *bool                     `json:"background_logging,omitempty"`
	DeviceID      *string                   `json:"device_id,omitempty"`
	Configured    *bool                     `json:"configured,omitempty"`
}

// UpdateConfig applies user-configured fields (app-owned).
func (r *AdapterRepo) UpdateConfig(ctx context.Context, id string, cfg AdapterConfig) (contracts.Adapter, error) {
	sets := []string{"updated_at = ?"}
	args := []any{EncodeTime(now())}
	if cfg.Name != nil {
		sets, args = append(sets, "name = ?"), append(args, nullStr(strings.TrimSpace(*cfg.Name)))
	}
	if cfg.Settings != nil {
		b, err := json.Marshal(cfg.Settings)
		if err != nil {
			return contracts.Adapter{}, err
		}
		sets, args = append(sets, "settings = ?"), append(args, string(b))
	}
	if cfg.BackgroundLog != nil {
		sets, args = append(sets, "background_logging = ?"), append(args, b2i(*cfg.BackgroundLog))
	}
	if cfg.DeviceID != nil {
		sets, args = append(sets, "device_id = ?"), append(args, nullStr(*cfg.DeviceID))
	}
	if cfg.Configured != nil {
		sets, args = append(sets, "configured = ?"), append(args, b2i(*cfg.Configured))
	}
	res, err := r.c.exec(ctx, "UPDATE adapters SET "+strings.Join(sets, ", ")+" WHERE id = ?", append(args, id)...)
	if err != nil {
		return contracts.Adapter{}, mapErr("adapter", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return contracts.Adapter{}, notFound("adapter", id)
	}
	return r.Get(ctx, id)
}

// MarkPresent records that the adapter with this identity is plugged in at
// devNode (broker-owned). A new identity creates an unconfigured adapter;
// an existing absent adapter has its reconnect count incremented. Identity
// descriptive fields are refreshed. It reports whether the adapter is new.
func (r *AdapterRepo) MarkPresent(ctx context.Context, ident contracts.AdapterIdentity, devNode string, at time.Time) (contracts.Adapter, bool, error) {
	if at.IsZero() {
		at = now()
	}
	existing, err := r.GetByKey(ctx, ident.Key)
	if IsNotFound(err) {
		a := contracts.Adapter{
			Identity: ident, State: contracts.AdapterPresent, DevNode: devNode,
			Settings: contracts.DefaultSerialSettings(), FirstSeen: at, LastSeen: at,
		}
		if err := r.Create(ctx, &a); err != nil {
			if IsConflict(err) { // raced with another writer; fall through to update
				return r.markExisting(ctx, ident, devNode, at)
			}
			return a, false, err
		}
		return a, true, nil
	}
	if err != nil {
		return existing, false, err
	}
	return r.markExisting(ctx, ident, devNode, at)
}

// markExisting updates presence of an already known adapter.
func (r *AdapterRepo) markExisting(ctx context.Context, ident contracts.AdapterIdentity, devNode string, at time.Time) (contracts.Adapter, bool, error) {
	res, err := r.c.exec(ctx, `UPDATE adapters SET
		reconnect_count = reconnect_count + CASE WHEN state = 'absent' THEN 1 ELSE 0 END,
		state = 'present', dev_node = ?, last_seen = ?, updated_at = ?,
		vendor_id = ?, product_id = ?, serial_number = ?, manufacturer = ?, product = ?,
		usb_interface = ?, usb_path = ?, driver = ?
		WHERE identity_key = ?`,
		devNode, EncodeTime(at), EncodeTime(now()), ident.VendorID, ident.ProductID, ident.SerialNumber,
		ident.Manufacturer, ident.Product, ident.Interface, ident.USBPath, ident.Driver, ident.Key)
	if err != nil {
		return contracts.Adapter{}, false, mapErr("adapter", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return contracts.Adapter{}, false, notFound("adapter", ident.Key)
	}
	a, err := r.GetByKey(ctx, ident.Key)
	return a, false, err
}

// MarkAbsent records that the adapter was unplugged (broker-owned). The
// dev_node is cleared; it is not part of identity.
func (r *AdapterRepo) MarkAbsent(ctx context.Context, key string, at time.Time) error {
	if at.IsZero() {
		at = now()
	}
	res, err := r.c.exec(ctx, "UPDATE adapters SET state = 'absent', dev_node = '', last_seen = ?, updated_at = ? WHERE identity_key = ?",
		EncodeTime(at), EncodeTime(now()), key)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return notFound("adapter", key)
	}
	return nil
}

// Delete removes an adapter.
func (r *AdapterRepo) Delete(ctx context.Context, id string) error {
	return deleteByID(ctx, r.c, "adapters", "adapter", id)
}

func deleteByID(ctx context.Context, c conn, table, what, id string) error {
	res, err := c.exec(ctx, "DELETE FROM "+table+" WHERE id = ?", id)
	if err != nil {
		return mapErr(what, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return notFound(what, id)
	}
	return nil
}
