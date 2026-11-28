package dbstore

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

func ptr[T any](v T) *T { return &v }

// openDB opens a fresh sqlite database; reopen(t, path) reopens it.
func openDB(t *testing.T) (*db.DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "t.db")
	return reopen(t, path), path
}

func reopen(t *testing.T, path string) *db.DB {
	t.Helper()
	d, err := db.Open(context.Background(), db.Options{DSN: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func wantCode(t *testing.T, err error, code contracts.ErrorCode) {
	t.Helper()
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}

func ids[T any](items []T, id func(T) string) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, id(it))
	}
	return out
}

func eq(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestOpen(t *testing.T) {
	if _, err := Open(context.Background(), nil, Options{}); err == nil {
		t.Fatal("nil db accepted")
	}
	d, _ := openDB(t)
	s, err := Open(context.Background(), d, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if s.Adapters == nil || s.Devices == nil || s.Groups == nil || s.Bookmarks == nil || s.Workspaces == nil ||
		s.Events == nil || s.Triggers == nil || s.Notify == nil || s.Scripts == nil || s.Transfer == nil || s.Storage == nil {
		t.Fatalf("missing store: %+v", s)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Open(ctx, d, Options{}); err == nil {
		t.Fatal("cancelled ctx: want error")
	}
}

func adapterID(a contracts.Adapter) string { return a.ID }

func TestAdapterRepo(t *testing.T) {
	ctx := context.Background()
	d, path := openDB(t)
	r := NewAdapterRepo(d)
	broker := d.Adapters()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var created []contracts.Adapter
	for _, sn := range []string{"FT000001", "FT000002", "FT000003"} {
		a, _, err := broker.MarkPresent(ctx, contracts.AdapterIdentity{Key: "usb-serial:0403:6001:" + sn, VendorID: "0403",
			ProductID: "6001", SerialNumber: sn, USBPath: "1-1.4"}, "/dev/ttyUSB0", at)
		if err != nil {
			t.Fatal(err)
		}
		created = append(created, a)
	}

	// Update user fields only.
	before := created[1]
	settings := contracts.SerialSettings{Baud: 115200, DataBits: 8, Parity: "none", StopBits: 1, Flow: "none"}
	got, err := r.UpdateAdapter(ctx, before.ID, api.AdapterPatch{Name: ptr("fw-01"), Settings: &settings,
		BackgroundLog: ptr(true), Configured: ptr(true)})
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "fw-01" || !got.Configured || !got.BackgroundLog || got.Settings != settings {
		t.Fatalf("user fields not applied: %+v", got)
	}
	// Presence fields untouched.
	if got.State != before.State || got.DevNode != before.DevNode || !got.FirstSeen.Equal(before.FirstSeen) ||
		!got.LastSeen.Equal(before.LastSeen) || got.ReconnectCount != before.ReconnectCount || got.Identity != before.Identity {
		t.Fatalf("presence changed:\nbefore %+v\nafter  %+v", before, got)
	}
	// Broker presence update is not undone by a later user update and vice versa.
	if err := broker.MarkAbsent(ctx, before.Identity.Key, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, err = r.UpdateAdapter(ctx, before.ID, api.AdapterPatch{Name: ptr("fw-02")})
	if err != nil {
		t.Fatal(err)
	}
	if got.State != contracts.AdapterAbsent || got.DevNode != "" || !got.Configured || got.Settings != settings {
		t.Fatalf("after absent+update: %+v", got)
	}

	// Not found.
	_, err = r.GetAdapter(ctx, "nope")
	wantCode(t, err, contracts.ErrNotFound)
	_, err = r.UpdateAdapter(ctx, "nope", api.AdapterPatch{Name: ptr("x")})
	wantCode(t, err, contracts.ErrNotFound)
	// Conflict: duplicate name.
	_, err = r.UpdateAdapter(ctx, created[0].ID, api.AdapterPatch{Name: ptr("fw-02")})
	wantCode(t, err, contracts.ErrConflict)
	// Unknown device reference.
	_, err = r.UpdateAdapter(ctx, created[0].ID, api.AdapterPatch{DeviceID: ptr("missing")})
	wantCode(t, err, contracts.ErrInvalid)

	// Listing: keyset by id, filter.
	all, err := r.ListAdapters(ctx, api.AdapterFilter{}, api.ListQuery{})
	if err != nil || len(all) != 3 {
		t.Fatalf("list all: %v %d", err, len(all))
	}
	want := ids(all, adapterID)
	p1, _ := r.ListAdapters(ctx, api.AdapterFilter{}, api.ListQuery{Limit: 2})
	p2, _ := r.ListAdapters(ctx, api.AdapterFilter{}, api.ListQuery{After: p1[len(p1)-1].ID, Limit: 2})
	if !eq(append(ids(p1, adapterID), ids(p2, adapterID)...), want) {
		t.Fatalf("paging %v %v want %v", ids(p1, adapterID), ids(p2, adapterID), want)
	}
	for i := 1; i < len(want); i++ {
		if want[i-1] >= want[i] {
			t.Fatalf("not id-ordered: %v", want)
		}
	}
	conf, _ := r.ListAdapters(ctx, api.AdapterFilter{Configured: ptr(true)}, api.ListQuery{})
	unconf, _ := r.ListAdapters(ctx, api.AdapterFilter{Configured: ptr(false)}, api.ListQuery{})
	if len(conf) != 1 || conf[0].ID != before.ID || len(unconf) != 2 {
		t.Fatalf("filter: %d %d", len(conf), len(unconf))
	}

	// Restart persistence.
	d.Close()
	r2 := NewAdapterRepo(reopen(t, path))
	a, err := r2.GetAdapter(ctx, before.ID)
	if err != nil || a.Name != "fw-02" || !a.Configured {
		t.Fatalf("after restart: %+v %v", a, err)
	}
	// Closed db errors propagate.
	d.Close()
	if _, err := NewAdapterRepo(d).ListAdapters(ctx, api.AdapterFilter{}, api.ListQuery{}); err == nil {
		t.Fatal("closed db: want error")
	}
}

func deviceID(d contracts.Device) string { return d.ID }

func TestDeviceRepo(t *testing.T) {
	ctx := context.Background()
	d, path := openDB(t)
	r := NewDeviceRepo(d)
	g := NewGroupRepo(d)
	grp, err := g.CreateGroup(ctx, contracts.DeviceGroup{Name: "HA-Pair-01"})
	if err != nil {
		t.Fatal(err)
	}
	var made []contracts.Device
	for i, name := range []string{"fw-a", "fw-b", "fw-c"} {
		dv := contracts.Device{Name: name, Labels: map[string]string{"site": "lab"}}
		if i < 2 {
			dv.Groups = []string{grp.ID}
		}
		out, err := r.CreateDevice(ctx, dv)
		if err != nil {
			t.Fatal(err)
		}
		if out.ID == "" || out.Labels["site"] != "lab" {
			t.Fatalf("create: %+v", out)
		}
		made = append(made, out)
	}
	// Conflicts: same id, same name.
	_, err = r.CreateDevice(ctx, contracts.Device{ID: made[0].ID, Name: "other"})
	wantCode(t, err, contracts.ErrConflict)
	_, err = r.CreateDevice(ctx, contracts.Device{Name: "fw-a"})
	wantCode(t, err, contracts.ErrConflict)
	_, err = r.CreateDevice(ctx, contracts.Device{Name: "fw-x", Groups: []string{"missing"}})
	wantCode(t, err, contracts.ErrInvalid)

	all, err := r.ListDevices(ctx, "", api.ListQuery{})
	if err != nil || len(all) != 3 {
		t.Fatalf("list: %v %d", err, len(all))
	}
	p1, _ := r.ListDevices(ctx, "", api.ListQuery{Limit: 2})
	p2, _ := r.ListDevices(ctx, "", api.ListQuery{After: p1[1].ID, Limit: 2})
	if !eq(append(ids(p1, deviceID), ids(p2, deviceID)...), ids(all, deviceID)) {
		t.Fatal("device paging mismatch")
	}
	inGrp, _ := r.ListDevices(ctx, grp.ID, api.ListQuery{})
	if len(inGrp) != 2 || inGrp[0].Groups[0] != grp.ID {
		t.Fatalf("group filter: %+v", inGrp)
	}
	gp1, _ := r.ListDevices(ctx, grp.ID, api.ListQuery{Limit: 1})
	gp2, _ := r.ListDevices(ctx, grp.ID, api.ListQuery{After: gp1[0].ID, Limit: 1})
	if len(gp1) != 1 || len(gp2) != 1 || gp1[0].ID >= gp2[0].ID {
		t.Fatal("group paging")
	}
	if none, _ := r.ListDevices(ctx, "nogroup", api.ListQuery{}); len(none) != 0 {
		t.Fatal("unknown group should list nothing")
	}

	// Patch: name and labels keep groups; empty groups clears.
	up, err := r.UpdateDevice(ctx, made[0].ID, api.DevicePatch{Name: ptr("fw-a2"), Labels: &map[string]string{"k": "v"}})
	if err != nil || up.Name != "fw-a2" || up.Labels["k"] != "v" || len(up.Groups) != 1 {
		t.Fatalf("patch: %+v %v", up, err)
	}
	inv := contracts.DeviceInventory{Vendor: contracts.InventoryField{Value: "acme", Locked: true}}
	up, err = r.UpdateDevice(ctx, made[0].ID, api.DevicePatch{Groups: &[]string{}, Inventory: &inv})
	if err != nil || len(up.Groups) != 0 || up.Inventory.Vendor.Value != "acme" {
		t.Fatalf("clear groups: %+v %v", up, err)
	}
	up, err = r.UpdateDevice(ctx, made[2].ID, api.DevicePatch{Groups: &[]string{grp.ID}})
	if err != nil || len(up.Groups) != 1 {
		t.Fatalf("set groups: %+v %v", up, err)
	}
	if up.NameSource != contracts.NameSourceUser {
		t.Fatalf("renamed device keeps name source %q", up.NameSource)
	}
	up, err = r.UpdateDevice(ctx, made[2].ID, api.DevicePatch{NameSource: ptr("auto")})
	if err != nil || up.NameSource != contracts.NameSourceAuto {
		t.Fatalf("explicit name source: %+v %v", up, err)
	}
	_, err = r.UpdateDevice(ctx, made[2].ID, api.DevicePatch{NameSource: ptr("x")})
	wantCode(t, err, contracts.ErrInvalid)
	_, err = r.UpdateDevice(ctx, "nope", api.DevicePatch{Name: ptr("x")})
	wantCode(t, err, contracts.ErrNotFound)
	_, err = r.UpdateDevice(ctx, made[1].ID, api.DevicePatch{Name: ptr("fw-a2")})
	wantCode(t, err, contracts.ErrConflict)

	_, err = r.GetDevice(ctx, "nope")
	wantCode(t, err, contracts.ErrNotFound)
	wantCode(t, r.DeleteDevice(ctx, "nope"), contracts.ErrNotFound)
	if err := r.DeleteDevice(ctx, made[1].ID); err != nil {
		t.Fatal(err)
	}

	// Restart.
	d.Close()
	r2 := NewDeviceRepo(reopen(t, path))
	all, _ = r2.ListDevices(ctx, "", api.ListQuery{})
	if len(all) != 2 {
		t.Fatalf("after restart: %d", len(all))
	}
	d.Close()
	if _, err := r.ListDevices(ctx, "", api.ListQuery{}); err == nil {
		t.Fatal("closed db: want error")
	}
	if _, err := r.ListDevices(ctx, grp.ID, api.ListQuery{}); err == nil {
		t.Fatal("closed db: want error")
	}
}

func groupID(g contracts.DeviceGroup) string { return g.ID }

func TestGroupRepo(t *testing.T) {
	ctx := context.Background()
	d, path := openDB(t)
	r := NewGroupRepo(d)
	a, err := r.CreateGroup(ctx, contracts.DeviceGroup{Name: "HA-Pair-01", Description: "pair", Labels: map[string]string{"env": "lab"}})
	if err != nil || a.ID == "" || a.Labels["env"] != "lab" {
		t.Fatalf("create: %+v %v", a, err)
	}
	_, err = r.CreateGroup(ctx, contracts.DeviceGroup{Name: "ha-pair-01"})
	wantCode(t, err, contracts.ErrConflict)
	b, err := r.CreateGroup(ctx, contracts.DeviceGroup{ID: "zz-group", Name: "Core"})
	if err != nil || b.Labels != nil {
		t.Fatalf("create b: %+v %v", b, err)
	}
	_, err = r.CreateGroup(ctx, contracts.DeviceGroup{ID: "zz-group", Name: "Other"})
	wantCode(t, err, contracts.ErrConflict)
	_, err = r.CreateGroup(ctx, contracts.DeviceGroup{Name: " "})
	wantCode(t, err, contracts.ErrInvalid)

	got, err := r.GetGroup(ctx, a.ID)
	if err != nil || got.Description != "pair" || got.Labels["env"] != "lab" {
		t.Fatalf("get: %+v %v", got, err)
	}
	_, err = r.GetGroup(ctx, "nope")
	wantCode(t, err, contracts.ErrNotFound)

	all, _ := r.ListGroups(ctx, api.ListQuery{})
	if !eq(ids(all, groupID), []string{a.ID, "zz-group"}) || all[0].Labels["env"] != "lab" {
		t.Fatalf("list: %+v", all)
	}
	p2, _ := r.ListGroups(ctx, api.ListQuery{After: a.ID, Limit: 1})
	if len(p2) != 1 || p2[0].ID != "zz-group" {
		t.Fatalf("paging: %+v", p2)
	}

	up, err := r.UpdateGroup(ctx, a.ID, api.GroupPatch{Name: ptr("HA-Pair-02"), Description: ptr("d2")})
	if err != nil || up.Name != "HA-Pair-02" || up.Description != "d2" || up.Labels["env"] != "lab" {
		t.Fatalf("update: %+v %v", up, err)
	}
	up, err = r.UpdateGroup(ctx, a.ID, api.GroupPatch{Labels: &map[string]string{}})
	if err != nil || up.Labels != nil {
		t.Fatalf("clear labels: %+v %v", up, err)
	}
	up, err = r.UpdateGroup(ctx, a.ID, api.GroupPatch{Labels: &map[string]string{"x": "y"}})
	if err != nil || up.Labels["x"] != "y" {
		t.Fatalf("set labels: %+v %v", up, err)
	}
	_, err = r.UpdateGroup(ctx, "nope", api.GroupPatch{Name: ptr("n")})
	wantCode(t, err, contracts.ErrNotFound)
	_, err = r.UpdateGroup(ctx, a.ID, api.GroupPatch{Name: ptr("Core")})
	wantCode(t, err, contracts.ErrConflict)

	// Restart keeps labels.
	d.Close()
	d = reopen(t, path)
	r = NewGroupRepo(d)
	got, err = r.GetGroup(ctx, a.ID)
	if err != nil || got.Labels["x"] != "y" {
		t.Fatalf("restart: %+v %v", got, err)
	}
	if err := r.DeleteGroup(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	wantCode(t, r.DeleteGroup(ctx, a.ID), contracts.ErrNotFound)
	var m map[string]string
	if err := d.Settings().Get(ctx, groupLabelsKey(a.ID), &m); !db.IsNotFound(err) {
		t.Fatalf("labels not removed: %v", err)
	}
	d.Close()
	if _, err := r.ListGroups(ctx, api.ListQuery{}); err == nil {
		t.Fatal("closed db: want error")
	}
	if _, err := r.GetGroup(ctx, "zz-group"); err == nil {
		t.Fatal("closed db: want error")
	}
	if _, err := r.CreateGroup(ctx, contracts.DeviceGroup{Name: "n"}); err == nil {
		t.Fatal("closed db: want error")
	}
}

func bookmarkID(b contracts.Bookmark) string { return b.ID }

func TestBookmarkRepo(t *testing.T) {
	ctx := context.Background()
	d, path := openDB(t)
	r := NewBookmarkRepo(d)
	wantCode(t, r.PutBookmark(ctx, contracts.Bookmark{}), contracts.ErrInvalid)
	ts := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	for _, b := range []contracts.Bookmark{
		{ID: "b1", SessionID: "s1", AdapterID: "a1", TS: ts, Comment: "one", CreatedBy: "user"},
		{ID: "b2", SessionID: "s2", TS: ts, CreatedBy: "trigger"},
		{ID: "b3", SessionID: "s1", TS: ts, CreatedBy: "user"},
		{SessionID: "s1", CreatedBy: "user"}, // id and ts assigned
	} {
		if err := r.PutBookmark(ctx, b); err != nil {
			t.Fatal(err)
		}
	}
	// Upsert by id is harmless and replaces.
	if err := r.PutBookmark(ctx, contracts.Bookmark{ID: "b1", SessionID: "s1", AdapterID: "a1", TS: ts, Comment: "edited", CreatedBy: "user"}); err != nil {
		t.Fatal(err)
	}
	all, err := r.ListBookmarks(ctx, "", api.ListQuery{})
	if err != nil || len(all) != 4 {
		t.Fatalf("list: %v %d", err, len(all))
	}
	s1, _ := r.ListBookmarks(ctx, "s1", api.ListQuery{})
	if len(s1) != 3 {
		t.Fatalf("session filter: %d", len(s1))
	}
	p1, _ := r.ListBookmarks(ctx, "s1", api.ListQuery{Limit: 2})
	p2, _ := r.ListBookmarks(ctx, "s1", api.ListQuery{After: p1[1].ID, Limit: 2})
	if !eq(append(ids(p1, bookmarkID), ids(p2, bookmarkID)...), ids(s1, bookmarkID)) {
		t.Fatal("bookmark paging")
	}
	d.Close()
	r = NewBookmarkRepo(reopen(t, path))
	all, _ = r.ListBookmarks(ctx, "", api.ListQuery{After: "b0", Limit: 1})
	b1 := all[0]
	if b1.ID != "b1" || b1.Comment != "edited" || b1.AdapterID != "a1" || !b1.TS.Equal(ts) || b1.CreatedBy != "user" {
		t.Fatalf("after restart: %+v", b1)
	}
	d.Close()
	if _, err := NewBookmarkRepo(d).ListBookmarks(ctx, "", api.ListQuery{}); err == nil {
		t.Fatal("closed db: want error")
	}
}

func wsID(w api.Workspace) string { return w.ID }

func TestWorkspaceRepo(t *testing.T) {
	ctx := context.Background()
	d, path := openDB(t)
	r := NewWorkspaceRepo(d)
	for _, id := range []string{"ws-b", "ws-a", "ws-c"} {
		w, err := r.PutWorkspace(ctx, api.Workspace{ID: id, Name: "Name " + id, Layout: json.RawMessage(`{"panes":[1,2]}`)})
		if err != nil || w.UpdatedAt.IsZero() {
			t.Fatalf("put: %+v %v", w, err)
		}
	}
	// Upsert replaces.
	if _, err := r.PutWorkspace(ctx, api.Workspace{ID: "ws-a", Name: "", Layout: json.RawMessage(`{"v":2}`)}); err != nil {
		t.Fatal(err)
	}
	_, err := r.PutWorkspace(ctx, api.Workspace{ID: ""})
	wantCode(t, err, contracts.ErrInvalid)
	_, err = r.PutWorkspace(ctx, api.Workspace{ID: "bad", Layout: json.RawMessage(`{`)})
	if err == nil {
		t.Fatal("invalid layout accepted")
	}
	if w, err := r.PutWorkspace(ctx, api.Workspace{ID: "ws-empty", Layout: json.RawMessage{}}); err != nil || string(w.Layout) != "null" {
		t.Fatalf("empty layout: %s %v", w.Layout, err)
	}
	if err := r.DeleteWorkspace(ctx, "ws-empty"); err != nil {
		t.Fatal(err)
	}

	w, err := r.GetWorkspace(ctx, "ws-a")
	if err != nil || w.Name != "" || string(w.Layout) != `{"v":2}` {
		t.Fatalf("get: %+v %v", w, err)
	}
	_, err = r.GetWorkspace(ctx, "nope")
	wantCode(t, err, contracts.ErrNotFound)

	all, _ := r.ListWorkspaces(ctx, api.ListQuery{})
	if !eq(ids(all, wsID), []string{"ws-a", "ws-b", "ws-c"}) {
		t.Fatalf("list order: %v", ids(all, wsID))
	}
	p, _ := r.ListWorkspaces(ctx, api.ListQuery{After: "ws-a", Limit: 1})
	if len(p) != 1 || p[0].ID != "ws-b" || p[0].Name != "Name ws-b" {
		t.Fatalf("page: %+v", p)
	}
	wantCode(t, r.DeleteWorkspace(ctx, "nope"), contracts.ErrNotFound)
	if err := r.DeleteWorkspace(ctx, "ws-c"); err != nil {
		t.Fatal(err)
	}

	d.Close()
	r = NewWorkspaceRepo(reopen(t, path))
	all, _ = r.ListWorkspaces(ctx, api.ListQuery{})
	if !eq(ids(all, wsID), []string{"ws-a", "ws-b"}) {
		t.Fatalf("after restart: %v", ids(all, wsID))
	}
	d.Close()
	if _, err := NewWorkspaceRepo(d).ListWorkspaces(ctx, api.ListQuery{}); err == nil {
		t.Fatal("closed db: want error")
	}
}

func TestDocTableLimits(t *testing.T) {
	ctx := context.Background()
	d, _ := openDB(t)
	tb := newDocTable(d, db.TableWorkspaces, "workspace", 2)
	for _, id := range []string{"a", "b"} {
		if err := tb.put(ctx, id, "", true, map[string]string{"id": id}); err != nil {
			t.Fatal(err)
		}
	}
	wantCode(t, tb.put(ctx, "c", "", true, map[string]string{}), contracts.ErrResourceLimit)
	if err := tb.put(ctx, "a", "x", false, json.RawMessage(`{"id":"a"}`)); err != nil {
		t.Fatalf("replace at cap: %v", err)
	}
	got, err := tb.get(ctx, "a")
	if err != nil || got.Name != "x" || got.Enabled {
		t.Fatalf("get: %+v %v", got, err)
	}
	if err := tb.del(ctx, "zzz", true); err != nil {
		t.Fatal(err)
	}
	// Many rows page through DocRepo's 1000-row pages.
	big := newDocTable(d, db.TableMacros, "macro", 0)
	for i := range 1005 {
		if err := big.put(ctx, string(rune('a'+i/1000))+time.Duration(i).String(), "", true, nil); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := big.list(ctx, "", 0)
	if err != nil || len(rows) != 1005 {
		t.Fatalf("big list %d %v", len(rows), err)
	}
	if got := decodeAll[struct{ X int }]("macros", []db.Doc{{ID: "bad", Body: json.RawMessage(`{"X":"s"}`)}}); len(got) != 0 {
		t.Fatal("undecodable row kept")
	}
	d.Close()
	if err := tb.put(ctx, "z", "", true, nil); err == nil {
		t.Fatal("closed db: want error")
	}
	if _, err := tb.list(ctx, "", 0); err == nil {
		t.Fatal("closed db: want error")
	}
}
