package api

import (
	"context"
	"os"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func readFile(name string) ([]byte, error) { return os.ReadFile(name) }

func code(err error) contracts.ErrorCode {
	if err == nil {
		return ""
	}
	return AsError(err).Code
}

func TestMemTableBounds(t *testing.T) {
	tb := newMemTable[int]("thing", 2)
	if err := tb.put("a", 1, true); err != nil {
		t.Fatal(err)
	}
	if code(tb.put("a", 1, true)) != contracts.ErrConflict {
		t.Fatal("dup create")
	}
	_ = tb.put("b", 2, true)
	if code(tb.put("c", 3, true)) != contracts.ErrResourceLimit {
		t.Fatal("capacity not enforced")
	}
	if err := tb.put("a", 9, false); err != nil {
		t.Fatal("replace at capacity must work")
	}
	if code(tb.delete("zz")) != contracts.ErrNotFound {
		t.Fatal("delete missing")
	}
	if _, err := tb.update("zz", func(*int) error { return nil }); code(err) != contracts.ErrNotFound {
		t.Fatal("update missing")
	}
	if _, err := tb.update("a", func(*int) error { return contracts.Errf(contracts.ErrInvalid, "x") }); code(err) != contracts.ErrInvalid {
		t.Fatal("update fn error")
	}
	if got := tb.list(ListQuery{}, nil); len(got) != 2 || got[0] != 9 {
		t.Fatalf("%v", got)
	}
	if got := tb.list(ListQuery{After: "a", Limit: 5}, nil); len(got) != 1 || got[0] != 2 {
		t.Fatalf("%v", got)
	}
	if newMemTable[int]("x", 0).max != DefaultMemCapacity {
		t.Fatal("default cap")
	}
}

func TestMemRepos(t *testing.T) {
	ctx := context.Background()
	ar := NewMemAdapterRepo(contracts.Adapter{Name: "auto-id"})
	if l, _ := ar.ListAdapters(ctx, AdapterFilter{}, ListQuery{Limit: 10}); len(l) != 1 || l[0].ID == "" {
		t.Fatal("seed without id")
	}
	if _, err := ar.UpdateAdapter(ctx, "missing", AdapterPatch{}); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := ar.GetAdapter(ctx, "missing"); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}

	dr := NewMemDeviceRepo()
	d, _ := dr.CreateDevice(ctx, contracts.Device{Name: "a", Groups: []string{"g"}, Labels: map[string]string{"k": "v"}})
	d.Groups[0] = "mutated" // returned copies must not alias storage
	got, _ := dr.GetDevice(ctx, d.ID)
	if got.Groups[0] != "g" {
		t.Fatal("aliasing")
	}
	if _, err := dr.CreateDevice(ctx, contracts.Device{ID: d.ID, Name: "dup"}); code(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
	if _, err := dr.UpdateDevice(ctx, "missing", DevicePatch{}); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}

	// Name source: a changed name becomes user-chosen, an explicit value wins, junk is rejected.
	ad, _ := dr.CreateDevice(ctx, contracts.Device{Name: "auto-1", NameSource: contracts.NameSourceAuto})
	if up, err := dr.UpdateDevice(ctx, ad.ID, DevicePatch{Labels: &map[string]string{"k": "v"}}); err != nil || up.NameSource != contracts.NameSourceAuto {
		t.Fatalf("label patch changed name source: %+v %v", up, err)
	}
	if up, err := dr.UpdateDevice(ctx, ad.ID, DevicePatch{Name: ptrOf("auto-1")}); err != nil || up.NameSource != contracts.NameSourceAuto {
		t.Fatalf("same name changed name source: %+v %v", up, err)
	}
	if up, err := dr.UpdateDevice(ctx, ad.ID, DevicePatch{Name: ptrOf("renamed")}); err != nil || up.NameSource != contracts.NameSourceUser {
		t.Fatalf("rename: %+v %v", up, err)
	}
	if up, err := dr.UpdateDevice(ctx, ad.ID, DevicePatch{NameSource: ptrOf("auto")}); err != nil || up.NameSource != contracts.NameSourceAuto {
		t.Fatalf("explicit: %+v %v", up, err)
	}
	if _, err := dr.UpdateDevice(ctx, ad.ID, DevicePatch{NameSource: ptrOf("bogus")}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}

	gr := NewMemGroupRepo()
	g, _ := gr.CreateGroup(ctx, contracts.DeviceGroup{Name: "G"})
	if _, err := gr.CreateGroup(ctx, contracts.DeviceGroup{ID: g.ID, Name: "Other"}); code(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
	if _, err := gr.GetGroup(ctx, "missing"); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}

	br := NewMemBookmarkRepo()
	_ = br.PutBookmark(ctx, contracts.Bookmark{SessionID: "s1"})
	_ = br.PutBookmark(ctx, contracts.Bookmark{ID: "x", SessionID: "s2"})
	_ = br.PutBookmark(ctx, contracts.Bookmark{ID: "x", SessionID: "s2", Comment: "upsert"})
	if l, _ := br.ListBookmarks(ctx, "s2", ListQuery{Limit: 10}); len(l) != 1 || l[0].Comment != "upsert" {
		t.Fatalf("%v", l)
	}
	if l, _ := br.ListBookmarks(ctx, "", ListQuery{Limit: 10}); len(l) != 2 {
		t.Fatalf("%v", l)
	}

	er := NewMemEventRepo(3)
	for i := 0; i < 5; i++ {
		_, _ = er.AppendEvent(ctx, contracts.Event{Type: "t"})
	}
	all, _ := er.ListEvents(ctx, EventQuery{})
	if len(all) != 3 || all[0].TS.IsZero() {
		t.Fatalf("ring bound: %d", len(all))
	}
	if NewMemEventRepo(0).max != 1000 {
		t.Fatal("default")
	}
}

func ptrOf[T any](v T) *T { return &v }
