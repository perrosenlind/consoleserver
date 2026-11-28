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

// DeviceRepo stores devices and their group membership.
type DeviceRepo struct {
	d *DB
	c conn
}

// Devices returns the device repository.
func (d *DB) Devices() *DeviceRepo { return &DeviceRepo{d: d, c: d.conn()} }

func scanDevice(s scanner) (contracts.Device, error) {
	var dv contracts.Device
	var inv, labels string
	if err := s.Scan(&dv.ID, &dv.Name, &inv, &labels, &dv.NameSource); err != nil {
		return dv, err
	}
	if err := json.Unmarshal([]byte(inv), &dv.Inventory); err != nil {
		return dv, err
	}
	if err := json.Unmarshal([]byte(labels), &dv.Labels); err != nil {
		return dv, err
	}
	if len(dv.Labels) == 0 {
		dv.Labels = nil
	}
	return dv, nil
}

func validName(what, name string) error {
	if strings.TrimSpace(name) == "" {
		return contracts.Errf(contracts.ErrInvalid, what+" name required")
	}
	return nil
}

// Create inserts a device and its group memberships (Groups are group IDs).
func (r *DeviceRepo) Create(ctx context.Context, dv *contracts.Device) error {
	if err := validName("device", dv.Name); err != nil {
		return err
	}
	if dv.ID == "" {
		dv.ID = NewID()
	}
	if dv.NameSource != contracts.NameSourceAuto {
		dv.NameSource = contracts.NameSourceUser
	}
	inv, _ := json.Marshal(dv.Inventory)
	labels, _ := json.Marshal(dv.Labels)
	t := EncodeTime(now())
	return r.d.InTx(ctx, func(tx *sql.Tx) error {
		c := conn{q: tx, dl: r.c.dl}
		if _, err := c.exec(ctx, "INSERT INTO devices (id, name, inventory, labels, name_source, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
			dv.ID, dv.Name, string(inv), string(labels), dv.NameSource, t, t); err != nil {
			return mapErr("device", err)
		}
		return setGroups(ctx, c, dv.ID, dv.Groups)
	})
}

func setGroups(ctx context.Context, c conn, deviceID string, groups []string) error {
	if _, err := c.exec(ctx, "DELETE FROM device_group_members WHERE device_id = ?", deviceID); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, g := range groups {
		if seen[g] {
			continue
		}
		seen[g] = true
		if _, err := c.exec(ctx, "INSERT INTO device_group_members (group_id, device_id) VALUES (?, ?)", g, deviceID); err != nil {
			return mapErr("device group membership", err)
		}
	}
	return nil
}

func groupsOf(ctx context.Context, c conn, deviceID string) ([]string, error) {
	rows, err := c.query(ctx, "SELECT group_id FROM device_group_members WHERE device_id = ? ORDER BY group_id", deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// Get returns a device by id, with Groups populated.
func (r *DeviceRepo) Get(ctx context.Context, id string) (contracts.Device, error) {
	dv, err := scanDevice(r.c.queryRow(ctx, "SELECT id, name, inventory, labels, name_source FROM devices WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return dv, notFound("device", id)
	}
	if err != nil {
		return dv, err
	}
	dv.Groups, err = groupsOf(ctx, r.c, id)
	return dv, err
}

// GetByName returns a device by its unique name.
func (r *DeviceRepo) GetByName(ctx context.Context, name string) (contracts.Device, error) {
	var id string
	err := r.c.queryRow(ctx, "SELECT id FROM devices WHERE name = ?", name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return contracts.Device{}, notFound("device", name)
	}
	if err != nil {
		return contracts.Device{}, err
	}
	return r.Get(ctx, id)
}

// ListOptions paginates by id cursor.
type ListOptions struct {
	Cursor string // return items with id > Cursor
	Limit  int    // default 100, max 1000
}

// List returns a page of devices ordered by id.
func (r *DeviceRepo) List(ctx context.Context, o ListOptions) (contracts.Page[contracts.Device], error) {
	limit := clampLimit(o.Limit, 100, 1000)
	page := contracts.Page[contracts.Device]{Items: []contracts.Device{}}
	rows, err := r.c.query(ctx, "SELECT id, name, inventory, labels, name_source FROM devices WHERE id > ? ORDER BY id LIMIT ?", o.Cursor, limit)
	if err != nil {
		return page, err
	}
	for rows.Next() {
		dv, err := scanDevice(rows)
		if err != nil {
			rows.Close()
			return page, err
		}
		page.Items = append(page.Items, dv)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return page, err
	}
	for i := range page.Items {
		if page.Items[i].Groups, err = groupsOf(ctx, r.c, page.Items[i].ID); err != nil {
			return page, err
		}
	}
	if len(page.Items) == limit {
		page.NextCursor = page.Items[len(page.Items)-1].ID
	}
	return page, nil
}

// Update replaces name, inventory, labels, name_source (empty = keep) and (when Groups is non-nil) group
// membership.
func (r *DeviceRepo) Update(ctx context.Context, dv contracts.Device) (contracts.Device, error) {
	if err := validName("device", dv.Name); err != nil {
		return dv, err
	}
	inv, _ := json.Marshal(dv.Inventory)
	labels, _ := json.Marshal(dv.Labels)
	err := r.d.InTx(ctx, func(tx *sql.Tx) error {
		c := conn{q: tx, dl: r.c.dl}
		if dv.NameSource == "" { // keep the stored value
			err := c.queryRow(ctx, "SELECT name_source FROM devices WHERE id = ?", dv.ID).Scan(&dv.NameSource)
			if errors.Is(err, sql.ErrNoRows) {
				return notFound("device", dv.ID)
			}
			if err != nil {
				return err
			}
		}
		res, err := c.exec(ctx, "UPDATE devices SET name = ?, inventory = ?, labels = ?, name_source = ?, updated_at = ? WHERE id = ?",
			dv.Name, string(inv), string(labels), dv.NameSource, EncodeTime(now()), dv.ID)
		if err != nil {
			return mapErr("device", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return notFound("device", dv.ID)
		}
		if dv.Groups != nil {
			return setGroups(ctx, c, dv.ID, dv.Groups)
		}
		return nil
	})
	if err != nil {
		return dv, err
	}
	return r.Get(ctx, dv.ID)
}

// SetGroups replaces the device's group membership.
func (r *DeviceRepo) SetGroups(ctx context.Context, id string, groups []string) error {
	return r.d.InTx(ctx, func(tx *sql.Tx) error {
		c := conn{q: tx, dl: r.c.dl}
		var n int
		if err := c.queryRow(ctx, "SELECT COUNT(*) FROM devices WHERE id = ?", id).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return notFound("device", id)
		}
		return setGroups(ctx, c, id, groups)
	})
}

// ApplyFingerprint merges fingerprinted inventory values into the device:
// non-empty values replace unlocked fields (source "fingerprint"); locked
// fields are never overwritten (§22).
func (r *DeviceRepo) ApplyFingerprint(ctx context.Context, id string, fp contracts.DeviceInventory) (contracts.Device, error) {
	dv, err := r.Get(ctx, id)
	if err != nil {
		return dv, err
	}
	MergeInventory(&dv.Inventory, fp)
	dv.Groups = nil // keep membership
	return r.Update(ctx, dv)
}

// MergeInventory applies fingerprint values from fp onto inv, skipping
// locked fields and empty values.
func MergeInventory(inv *contracts.DeviceInventory, fp contracts.DeviceInventory) {
	pairs := []struct{ dst, src *contracts.InventoryField }{
		{&inv.Vendor, &fp.Vendor}, {&inv.Platform, &fp.Platform}, {&inv.Hostname, &fp.Hostname},
		{&inv.Model, &fp.Model}, {&inv.Serial, &fp.Serial}, {&inv.Version, &fp.Version}, {&inv.HARole, &fp.HARole},
	}
	for _, p := range pairs {
		if p.dst.Locked || p.src.Value == "" {
			continue
		}
		p.dst.Value, p.dst.Source = p.src.Value, "fingerprint"
	}
}

// Delete removes a device; adapters referencing it have device_id cleared.
func (r *DeviceRepo) Delete(ctx context.Context, id string) error {
	return deleteByID(ctx, r.c, "devices", "device", id)
}

// Group is a device group (§14).
type Group struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	DeviceIDs   []string  `json:"device_ids"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// GroupRepo stores device groups.
type GroupRepo struct {
	d *DB
	c conn
}

// Groups returns the device group repository.
func (d *DB) Groups() *GroupRepo { return &GroupRepo{d: d, c: d.conn()} }

func scanGroup(s scanner) (Group, error) {
	var g Group
	var ca, ua string
	if err := s.Scan(&g.ID, &g.Name, &g.Description, &ca, &ua); err != nil {
		return g, err
	}
	var err error
	if g.CreatedAt, err = DecodeTime(ca); err != nil {
		return g, err
	}
	g.UpdatedAt, err = DecodeTime(ua)
	return g, err
}

func (r *GroupRepo) members(ctx context.Context, id string) ([]string, error) {
	rows, err := r.c.query(ctx, "SELECT device_id FROM device_group_members WHERE group_id = ? ORDER BY device_id", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Create inserts a group.
func (r *GroupRepo) Create(ctx context.Context, g *Group) error {
	if err := validName("group", g.Name); err != nil {
		return err
	}
	if g.ID == "" {
		g.ID = NewID()
	}
	t := now()
	g.CreatedAt, g.UpdatedAt = t, t
	_, err := r.c.exec(ctx, "INSERT INTO device_groups (id, name, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
		g.ID, g.Name, g.Description, EncodeTime(t), EncodeTime(t))
	if err != nil {
		return mapErr("group", err)
	}
	for _, d := range g.DeviceIDs {
		if err := r.AddMember(ctx, g.ID, d); err != nil {
			return err
		}
	}
	if g.DeviceIDs == nil {
		g.DeviceIDs = []string{}
	}
	return nil
}

// Get returns a group with its members.
func (r *GroupRepo) Get(ctx context.Context, id string) (Group, error) {
	g, err := scanGroup(r.c.queryRow(ctx, "SELECT id, name, description, created_at, updated_at FROM device_groups WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return g, notFound("group", id)
	}
	if err != nil {
		return g, err
	}
	g.DeviceIDs, err = r.members(ctx, id)
	return g, err
}

// List returns all groups ordered by name.
func (r *GroupRepo) List(ctx context.Context) ([]Group, error) {
	rows, err := r.c.query(ctx, "SELECT id, name, description, created_at, updated_at FROM device_groups ORDER BY name LIMIT ?", maxList)
	if err != nil {
		return nil, err
	}
	out := []Group{}
	for rows.Next() {
		g, err := scanGroup(rows)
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
		if out[i].DeviceIDs, err = r.members(ctx, out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Update changes name and description.
func (r *GroupRepo) Update(ctx context.Context, id, name, description string) (Group, error) {
	if err := validName("group", name); err != nil {
		return Group{}, err
	}
	res, err := r.c.exec(ctx, "UPDATE device_groups SET name = ?, description = ?, updated_at = ? WHERE id = ?",
		name, description, EncodeTime(now()), id)
	if err != nil {
		return Group{}, mapErr("group", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Group{}, notFound("group", id)
	}
	return r.Get(ctx, id)
}

// Delete removes a group and its memberships.
func (r *GroupRepo) Delete(ctx context.Context, id string) error {
	return deleteByID(ctx, r.c, "device_groups", "group", id)
}

// AddMember adds a device to a group (idempotent).
func (r *GroupRepo) AddMember(ctx context.Context, groupID, deviceID string) error {
	var n int
	if err := r.c.queryRow(ctx, "SELECT COUNT(*) FROM device_group_members WHERE group_id = ? AND device_id = ?", groupID, deviceID).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	_, err := r.c.exec(ctx, "INSERT INTO device_group_members (group_id, device_id) VALUES (?, ?)", groupID, deviceID)
	return mapErr("device group membership", err)
}

// RemoveMember removes a device from a group (idempotent).
func (r *GroupRepo) RemoveMember(ctx context.Context, groupID, deviceID string) error {
	_, err := r.c.exec(ctx, "DELETE FROM device_group_members WHERE group_id = ? AND device_id = ?", groupID, deviceID)
	return err
}
