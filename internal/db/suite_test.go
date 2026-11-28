package db

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// The repository suite runs against every backend: sqlite in db_test.go and
// postgres in postgres_test.go (build tag postgres).

func runSuite(t *testing.T, d *DB) {
	t.Run("Adapters", func(t *testing.T) { testAdapters(t, d) })
	t.Run("Devices", func(t *testing.T) { testDevicesAndGroups(t, d) })
	t.Run("DeviceNameSource", func(t *testing.T) { testNameSource(t, d) })
	t.Run("Bookmarks", func(t *testing.T) { testBookmarks(t, d) })
	t.Run("Events", func(t *testing.T) { testEvents(t, d) })
	t.Run("Settings", func(t *testing.T) { testSettings(t, d) })
	t.Run("SessionsMeta", func(t *testing.T) { testSessionsMeta(t, d) })
	t.Run("Docs", func(t *testing.T) { testDocs(t, d) })
	t.Run("MigrateIdempotent", func(t *testing.T) {
		if err := d.Migrate(context.Background()); err != nil {
			t.Fatal(err)
		}
		v, err := d.SchemaVersion(context.Background())
		ms, _ := Migrations(d.Dialect())
		if err != nil || v != len(ms) {
			t.Fatalf("version %d %v", v, err)
		}
	})
}

func ptr[T any](v T) *T { return &v }

func testAdapters(t *testing.T, d *DB) {
	ctx := context.Background()
	r := d.Adapters()
	ident := contracts.AdapterIdentity{Key: "usb-serial:0403:6001:FT000001", VendorID: "0403", ProductID: "6001", SerialNumber: "FT000001", USBPath: "1-1.4", Driver: "ftdi_sio"}
	t0 := time.Date(2026, 3, 1, 10, 0, 0, 123456789, time.UTC)

	a, created, err := r.MarkPresent(ctx, ident, "/dev/ttyUSB0", t0)
	if err != nil || !created {
		t.Fatalf("first present: %v %v", created, err)
	}
	if a.Configured || a.BackgroundLog || a.State != contracts.AdapterPresent || a.Settings.Baud != 9600 || !a.FirstSeen.Equal(t0) {
		t.Fatalf("new adapter %+v", a)
	}
	// Still present: no reconnect increment.
	a, created, err = r.MarkPresent(ctx, ident, "/dev/ttyUSB0", t0.Add(time.Second))
	if err != nil || created || a.ReconnectCount != 0 {
		t.Fatalf("repeat present: %v %+v", err, a)
	}
	if err := r.MarkAbsent(ctx, ident.Key, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	a, _ = r.Get(ctx, a.ID)
	if a.State != contracts.AdapterAbsent || a.DevNode != "" {
		t.Fatalf("absent %+v", a)
	}
	ident.USBPath = "1-1.3"
	a, _, err = r.MarkPresent(ctx, ident, "/dev/ttyUSB3", t0.Add(2*time.Minute))
	if err != nil || a.ReconnectCount != 1 || a.DevNode != "/dev/ttyUSB3" || a.Identity.USBPath != "1-1.3" || !a.LastSeen.Equal(t0.Add(2*time.Minute)) {
		t.Fatalf("reconnect %+v %v", a, err)
	}
	if err := r.MarkAbsent(ctx, "nope", time.Time{}); !IsNotFound(err) {
		t.Fatalf("absent unknown: %v", err)
	}

	// User configuration.
	dev := contracts.Device{Name: "FGT-LAB-A"}
	if err := d.Devices().Create(ctx, &dev); err != nil {
		t.Fatal(err)
	}
	s := contracts.SerialSettings{Baud: 115200, DataBits: 8, Parity: contracts.ParityNone, StopBits: 1, Flow: contracts.FlowNone}
	a, err = r.UpdateConfig(ctx, a.ID, AdapterConfig{Name: ptr("CONSOLE-07"), Settings: &s, BackgroundLog: ptr(true), DeviceID: &dev.ID, Configured: ptr(true)})
	if err != nil || a.Name != "CONSOLE-07" || a.Settings.Baud != 115200 || !a.BackgroundLog || a.DeviceID != dev.ID || !a.Configured {
		t.Fatalf("configure %+v %v", a, err)
	}
	if _, err := r.UpdateConfig(ctx, a.ID, AdapterConfig{DeviceID: ptr("missing")}); err == nil {
		t.Fatal("dangling device_id accepted")
	}
	if _, err := r.UpdateConfig(ctx, "missing", AdapterConfig{}); !IsNotFound(err) {
		t.Fatalf("update unknown: %v", err)
	}

	// Second adapter: name uniqueness, unnamed adapters coexist.
	b := contracts.Adapter{Identity: contracts.AdapterIdentity{Key: "usb-path:067b:2303:1-1.2"}}
	c := contracts.Adapter{Identity: contracts.AdapterIdentity{Key: "platform:/dev/ttyAMA0"}}
	if err := r.Create(ctx, &b); err != nil {
		t.Fatal(err)
	}
	if err := r.Create(ctx, &c); err != nil {
		t.Fatal("two unnamed adapters must coexist:", err)
	}
	if _, err := r.UpdateConfig(ctx, b.ID, AdapterConfig{Name: ptr("CONSOLE-07")}); !IsConflict(err) {
		t.Fatalf("duplicate name: %v", err)
	}
	dup := contracts.Adapter{Identity: b.Identity}
	if err := r.Create(ctx, &dup); !IsConflict(err) {
		t.Fatalf("duplicate key: %v", err)
	}
	if err := r.Create(ctx, &contracts.Adapter{}); err == nil {
		t.Fatal("empty key accepted")
	}

	all, err := r.List(ctx, AdapterFilter{})
	if err != nil || len(all) != 3 || all[0].Name != "CONSOLE-07" {
		t.Fatalf("list %v %+v", err, all)
	}
	unconf, _ := r.List(ctx, AdapterFilter{Configured: ptr(false)})
	byDev, _ := r.List(ctx, AdapterFilter{DeviceID: dev.ID})
	if len(unconf) != 2 || len(byDev) != 1 {
		t.Fatalf("filters %d %d", len(unconf), len(byDev))
	}
	got, err := r.GetByKey(ctx, ident.Key)
	if err != nil || got.ID != a.ID {
		t.Fatal(err)
	}

	// Deleting the device clears the adapter's device_id.
	if err := d.Devices().Delete(ctx, dev.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.Get(ctx, a.ID); got.DeviceID != "" {
		t.Fatalf("device_id not cleared: %q", got.DeviceID)
	}
	if err := r.Delete(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if err := r.Delete(ctx, c.ID); !IsNotFound(err) {
		t.Fatalf("double delete: %v", err)
	}
	if _, err := r.Get(ctx, c.ID); !IsNotFound(err) {
		t.Fatal(err)
	}
}

func testDevicesAndGroups(t *testing.T, d *DB) {
	ctx := context.Background()
	devs, groups := d.Devices(), d.Groups()
	lab := Group{Name: "lab", Description: "lab rack"}
	if err := groups.Create(ctx, &lab); err != nil {
		t.Fatal(err)
	}
	if err := groups.Create(ctx, &Group{Name: "lab"}); !IsConflict(err) {
		t.Fatalf("dup group: %v", err)
	}
	if err := groups.Create(ctx, &Group{Name: " "}); err == nil {
		t.Fatal("blank group name")
	}
	dv := contracts.Device{Name: "FSW-01", Groups: []string{lab.ID, lab.ID}, Labels: map[string]string{"rack": "A"}}
	dv.Inventory.Hostname = contracts.InventoryField{Value: "fsw-manual", Source: "manual", Locked: true}
	if err := devs.Create(ctx, &dv); err != nil {
		t.Fatal(err)
	}
	if err := devs.Create(ctx, &contracts.Device{Name: "FSW-01"}); !IsConflict(err) {
		t.Fatalf("dup device: %v", err)
	}
	if err := devs.Create(ctx, &contracts.Device{Name: "X", Groups: []string{"missing"}}); err == nil {
		t.Fatal("membership in unknown group accepted")
	}
	if _, err := devs.GetByName(ctx, "X"); !IsNotFound(err) {
		t.Fatal("failed create must roll back")
	}
	got, err := devs.GetByName(ctx, "FSW-01")
	if err != nil || len(got.Groups) != 1 || got.Labels["rack"] != "A" || !got.Inventory.Hostname.Locked {
		t.Fatalf("%+v %v", got, err)
	}

	fp := contracts.DeviceInventory{
		Vendor:   contracts.InventoryField{Value: "Fortinet"},
		Hostname: contracts.InventoryField{Value: "fsw-detected"},
	}
	got, err = devs.ApplyFingerprint(ctx, dv.ID, fp)
	if err != nil || got.Inventory.Vendor.Value != "Fortinet" || got.Inventory.Vendor.Source != "fingerprint" || got.Inventory.Hostname.Value != "fsw-manual" || len(got.Groups) != 1 {
		t.Fatalf("fingerprint %+v %v", got, err)
	}
	if _, err := devs.ApplyFingerprint(ctx, "missing", fp); !IsNotFound(err) {
		t.Fatal(err)
	}

	got.Name, got.Groups = "FSW-02", []string{}
	got, err = devs.Update(ctx, got)
	if err != nil || got.Name != "FSW-02" || len(got.Groups) != 0 {
		t.Fatalf("update %+v %v", got, err)
	}
	if _, err := devs.Update(ctx, contracts.Device{ID: "missing", Name: "n"}); !IsNotFound(err) {
		t.Fatal(err)
	}
	if _, err := devs.Update(ctx, contracts.Device{ID: dv.ID}); err == nil {
		t.Fatal("blank name accepted")
	}
	if err := devs.SetGroups(ctx, dv.ID, []string{lab.ID}); err != nil {
		t.Fatal(err)
	}
	if err := devs.SetGroups(ctx, "missing", nil); !IsNotFound(err) {
		t.Fatal(err)
	}

	other := contracts.Device{Name: "FGT-02"}
	_ = devs.Create(ctx, &other)
	if err := groups.AddMember(ctx, lab.ID, other.ID); err != nil {
		t.Fatal(err)
	}
	if err := groups.AddMember(ctx, lab.ID, other.ID); err != nil {
		t.Fatal("AddMember must be idempotent")
	}
	g, err := groups.Get(ctx, lab.ID)
	if err != nil || len(g.DeviceIDs) != 2 || g.CreatedAt.IsZero() {
		t.Fatalf("%+v %v", g, err)
	}
	if err := groups.RemoveMember(ctx, lab.ID, other.ID); err != nil {
		t.Fatal(err)
	}
	g, err = groups.Update(ctx, lab.ID, "lab-2", "renamed")
	if err != nil || g.Name != "lab-2" || len(g.DeviceIDs) != 1 {
		t.Fatalf("%+v %v", g, err)
	}
	if _, err := groups.Update(ctx, "missing", "x", ""); !IsNotFound(err) {
		t.Fatal(err)
	}
	if _, err := groups.Update(ctx, lab.ID, "", ""); err == nil {
		t.Fatal("blank name")
	}
	gl, err := groups.List(ctx)
	if err != nil || len(gl) != 1 || len(gl[0].DeviceIDs) != 1 {
		t.Fatalf("%+v %v", gl, err)
	}

	// Pagination.
	for _, n := range []string{"P1", "P2", "P3"} {
		_ = devs.Create(ctx, &contracts.Device{Name: n})
	}
	var seen int
	cursor := ""
	for range 10 {
		p, err := devs.List(ctx, ListOptions{Cursor: cursor, Limit: 2})
		if err != nil {
			t.Fatal(err)
		}
		seen += len(p.Items)
		if p.NextCursor == "" {
			break
		}
		cursor = p.NextCursor
	}
	if seen != 5 {
		t.Fatalf("paged %d devices", seen)
	}

	// Deleting a group removes memberships; deleting a device too.
	if err := groups.Delete(ctx, lab.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := devs.Get(ctx, dv.ID); len(got.Groups) != 0 {
		t.Fatal("membership survived group delete")
	}
	if _, err := groups.Get(ctx, lab.ID); !IsNotFound(err) {
		t.Fatal(err)
	}
}

func testBookmarks(t *testing.T, d *DB) {
	ctx := context.Background()
	r := d.Bookmarks()
	base := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	for i := range 3 {
		b := contracts.Bookmark{SessionID: "S1", AdapterID: "A1", TS: base.Add(time.Duration(i) * time.Hour), Comment: "c", CreatedBy: contracts.SourceWeb}
		if err := r.Create(ctx, &b); err != nil {
			t.Fatal(err)
		}
	}
	nb := contracts.Bookmark{SessionID: "S2", CreatedBy: contracts.SourceMCP}
	if err := r.Create(ctx, &nb); err != nil || nb.TS.IsZero() {
		t.Fatal(err)
	}
	if err := r.Create(ctx, &contracts.Bookmark{}); err == nil {
		t.Fatal("missing session accepted")
	}
	l, err := r.ListBySession(ctx, "S1", 0)
	if err != nil || len(l) != 3 || !l[0].TS.Equal(base) || l[0].CreatedBy != contracts.SourceWeb {
		t.Fatalf("%+v %v", l, err)
	}
	l, _ = r.ListByAdapter(ctx, "A1", base.Add(30*time.Minute), base.Add(2*time.Hour), 0)
	if len(l) != 1 {
		t.Fatalf("range: %d", len(l))
	}
	l, _ = r.ListByAdapter(ctx, "A1", time.Time{}, time.Time{}, 2)
	if len(l) != 2 {
		t.Fatalf("limit: %d", len(l))
	}
	got, err := r.Get(ctx, nb.ID)
	if err != nil || got.AdapterID != "" || got.SessionID != "S2" {
		t.Fatalf("%+v %v", got, err)
	}
	if err := r.Delete(ctx, nb.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Get(ctx, nb.ID); !IsNotFound(err) {
		t.Fatal(err)
	}
}

func testEvents(t *testing.T, d *DB) {
	ctx := context.Background()
	r := d.Events()
	old := time.Now().Add(-48 * time.Hour)
	for i := range 5 {
		e := contracts.Event{Category: "usb", Type: "adapter.added", Message: "m", AdapterID: "A1", Data: map[string]any{"i": i}}
		if i == 0 {
			e.TS = old
		}
		if i%2 == 1 {
			e.Category = "audit"
			e.Source = contracts.SourceREST
		}
		if err := r.Append(ctx, &e); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Append(ctx, &contracts.Event{Type: "x"}); err == nil {
		t.Fatal("missing category accepted")
	}
	if err := r.Append(ctx, &contracts.Event{Category: "x", Type: "y", Data: map[string]any{"f": func() {}}}); err == nil {
		t.Fatal("unmarshalable data accepted")
	}
	p, err := r.List(ctx, EventFilter{Limit: 2})
	if err != nil || len(p.Items) != 2 || p.NextCursor == "" || p.Items[0].Severity != "info" || p.Items[0].Data["i"].(float64) != 0 {
		t.Fatalf("%+v %v", p, err)
	}
	p2, _ := r.List(ctx, EventFilter{SinceID: p.NextCursor})
	if len(p2.Items) != 3 || p2.NextCursor != "" || p2.Items[0].ID <= p.Items[1].ID {
		t.Fatalf("cursor page %+v", p2)
	}
	audit, _ := r.List(ctx, EventFilter{Category: "audit"})
	if len(audit.Items) != 2 || audit.Items[0].Source != contracts.SourceREST {
		t.Fatalf("category %+v", audit)
	}
	recent, _ := r.List(ctx, EventFilter{From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Hour)})
	if len(recent.Items) != 4 {
		t.Fatalf("time range %d", len(recent.Items))
	}
	n, err := r.Prune(ctx, time.Now().Add(-24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("prune %d %v", n, err)
	}
}

func testSettings(t *testing.T, d *DB) {
	ctx := context.Background()
	r := d.Settings()
	type ui struct{ Theme string }
	if err := r.Set(ctx, "ui", ui{"dark"}); err != nil {
		t.Fatal(err)
	}
	if err := r.Set(ctx, "ui", ui{"light"}); err != nil {
		t.Fatal(err)
	}
	var got ui
	if err := r.Get(ctx, "ui", &got); err != nil || got.Theme != "light" {
		t.Fatal(got, err)
	}
	if err := r.Get(ctx, "nope", &got); !IsNotFound(err) {
		t.Fatal(err)
	}
	if err := r.Set(ctx, "", 1); err == nil {
		t.Fatal("empty key")
	}
	if err := r.Set(ctx, "bad", func() {}); err == nil {
		t.Fatal("unmarshalable")
	}
	_ = r.Set(ctx, "n", 5)
	all, err := r.All(ctx)
	if err != nil || len(all) != 2 || string(all["n"]) != "5" {
		t.Fatal(all, err)
	}
	if err := r.Delete(ctx, "n"); err != nil {
		t.Fatal(err)
	}
	if err := r.Get(ctx, "n", new(int)); !IsNotFound(err) {
		t.Fatal(err)
	}
}

func testSessionsMeta(t *testing.T, d *DB) {
	ctx := context.Background()
	r := d.SessionsMeta()
	s := contracts.Session{ID: "S1", Kind: contracts.KindSerial, Target: "A1", Title: "console", State: contracts.SessionActive,
		TXMode: contracts.TXShared, Logging: true, Clients: []contracts.Attachment{{ClientID: "c1"}}}
	if err := r.Upsert(ctx, s); err != nil {
		t.Fatal(err)
	}
	s.Title = "renamed"
	if err := r.Upsert(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := r.Upsert(ctx, contracts.Session{}); err == nil {
		t.Fatal("empty id accepted")
	}
	s2 := s
	s2.ID, s2.CreatedAt = "S2", time.Now().Add(time.Hour)
	_ = r.Upsert(ctx, s2)
	m, err := r.Get(ctx, "S1")
	if err != nil || m.Session.Title != "renamed" || len(m.Session.Clients) != 0 || !m.ClosedAt.IsZero() || !m.Session.Logging {
		t.Fatalf("%+v %v", m, err)
	}
	if err := r.MarkClosed(ctx, "S1", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := r.MarkClosed(ctx, "nope", time.Time{}); !IsNotFound(err) {
		t.Fatal(err)
	}
	m, _ = r.Get(ctx, "S1")
	if m.Session.State != contracts.SessionClosed || m.ClosedAt.IsZero() {
		t.Fatalf("%+v", m)
	}
	open, _ := r.List(ctx, true, 0)
	all, _ := r.List(ctx, false, 0)
	if len(open) != 1 || len(all) != 2 || all[0].Session.ID != "S2" {
		t.Fatalf("open %d all %d", len(open), len(all))
	}
	if err := r.Delete(ctx, "S2"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Get(ctx, "S2"); !IsNotFound(err) {
		t.Fatal(err)
	}
}

func testDocs(t *testing.T, d *DB) {
	ctx := context.Background()
	for _, table := range DocTables {
		r, err := d.Docs(table)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := r.Create(ctx, "first", map[string]any{"k": "v"}, true)
		if err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		got, err := r.Get(ctx, doc.ID)
		if err != nil || got.Name != "first" || !got.Enabled || string(got.Body) != `{"k":"v"}` {
			t.Fatalf("%s: %+v %v", table, got, err)
		}
	}
	if _, err := d.Docs("adapters"); err == nil {
		t.Fatal("non-doc table accepted")
	}
	r := d.MustDocs(TableMacros)
	doc, err := r.Create(ctx, "reboot", json.RawMessage(`{"steps":["a"]}`), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Create(ctx, "x", json.RawMessage(`{bad`), true); err == nil {
		t.Fatal("invalid raw JSON accepted")
	}
	if _, err := r.Create(ctx, "", nil, true); err == nil {
		t.Fatal("blank name accepted")
	}
	if _, err := r.Create(ctx, "x", func() {}, true); err == nil {
		t.Fatal("unmarshalable body accepted")
	}
	if _, err := r.Create(ctx, "big", json.RawMessage(`"`+bigString(maxDocBody)+`"`), true); err == nil {
		t.Fatal("oversized body accepted")
	}
	nilDoc, err := r.Create(ctx, "empty", nil, true)
	if err != nil || string(nilDoc.Body) != "{}" {
		t.Fatal(err)
	}
	upd, err := r.Update(ctx, doc.ID, "reboot2", map[string]int{"n": 1}, true)
	if err != nil || upd.Name != "reboot2" || !upd.Enabled {
		t.Fatalf("%+v %v", upd, err)
	}
	var body map[string]int
	if err := upd.Decode(&body); err != nil || body["n"] != 1 {
		t.Fatal(body, err)
	}
	if _, err := r.Update(ctx, "missing", "n", nil, true); !IsNotFound(err) {
		t.Fatal(err)
	}
	if _, err := r.Update(ctx, doc.ID, "", nil, true); err == nil {
		t.Fatal("blank name")
	}
	if _, err := r.Update(ctx, doc.ID, "n", func() {}, true); err == nil {
		t.Fatal("bad body")
	}
	if err := r.SetEnabled(ctx, doc.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := r.SetEnabled(ctx, "missing", false); !IsNotFound(err) {
		t.Fatal(err)
	}
	en, _ := r.List(ctx, DocListOptions{EnabledOnly: true})
	all, _ := r.List(ctx, DocListOptions{})
	if len(en.Items) != 2 || len(all.Items) != 3 {
		t.Fatalf("enabled %d all %d", len(en.Items), len(all.Items))
	}
	p, _ := r.List(ctx, DocListOptions{ListOptions: ListOptions{Limit: 1}})
	if len(p.Items) != 1 || p.NextCursor == "" {
		t.Fatalf("%+v", p)
	}
	byName, err := r.GetByName(ctx, "reboot2")
	if err != nil || byName.ID != doc.ID {
		t.Fatal(err)
	}
	if _, err := r.GetByName(ctx, "nope"); !IsNotFound(err) {
		t.Fatal(err)
	}
	if err := r.Delete(ctx, doc.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Get(ctx, doc.ID); !IsNotFound(err) {
		t.Fatal(err)
	}

	// Profiles hold secret references only.
	ssh := d.MustDocs(TableSSHProfiles)
	if _, err := ssh.Create(ctx, "fw", map[string]any{"host": "192.0.2.1", "username": "admin", "password_ref": "vault:fw"}, true); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []any{
		map[string]any{"host": "192.0.2.1", "password": "hunter2"},
		map[string]any{"auth": map[string]any{"Private_Key": "-----BEGIN"}},
		map[string]any{"jump": []any{map[string]any{"passphrase": 1}}},
	} {
		if _, err := ssh.Create(ctx, "bad", bad, true); err == nil {
			t.Fatalf("secret value accepted: %v", bad)
		}
	}
	if _, err := ssh.Create(ctx, "ok", map[string]any{"password": ""}, true); err != nil {
		t.Fatal("empty secret placeholder should be allowed:", err)
	}
}

func bigString(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = 'a'
	}
	return string(b)
}

func testNameSource(t *testing.T, d *DB) {
	ctx := context.Background()
	r := d.Devices()
	user := contracts.Device{Name: "ns-user"}
	auto := contracts.Device{Name: "ns-auto", NameSource: contracts.NameSourceAuto}
	bogus := contracts.Device{Name: "ns-bogus", NameSource: "weird"}
	for _, dv := range []*contracts.Device{&user, &auto, &bogus} {
		if err := r.Create(ctx, dv); err != nil {
			t.Fatal(err)
		}
	}
	for dv, want := range map[*contracts.Device]string{&user: "user", &auto: "auto", &bogus: "user"} {
		got, err := r.Get(ctx, dv.ID)
		if err != nil || got.NameSource != want {
			t.Fatalf("%s: %q %v want %q", dv.Name, got.NameSource, err, want)
		}
	}
	// Empty NameSource on Update keeps the stored value; an explicit one replaces it.
	got, _ := r.Get(ctx, auto.ID)
	got.Name, got.NameSource = "ns-auto2", ""
	up, err := r.Update(ctx, got)
	if err != nil || up.NameSource != contracts.NameSourceAuto || up.Name != "ns-auto2" {
		t.Fatalf("keep: %+v %v", up, err)
	}
	up.NameSource = contracts.NameSourceUser
	if up, err = r.Update(ctx, up); err != nil || up.NameSource != contracts.NameSourceUser {
		t.Fatalf("set: %+v %v", up, err)
	}
	if _, err := r.Update(ctx, contracts.Device{ID: "missing", Name: "x"}); err == nil {
		t.Fatal("update of a missing device must fail")
	}
	page, err := r.List(ctx, ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, dv := range page.Items {
		if dv.NameSource == "" {
			t.Fatalf("list lost name_source: %+v", dv)
		}
	}
}
