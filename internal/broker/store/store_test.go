package store

import (
	"context"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestMemory(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	m.MaxEvents = 2
	for i, c := range []string{"lock", "audit", "lock"} {
		m.AppendEvent(ctx, contracts.Event{ID: string(rune('a' + i)), Category: c})
	}
	if got := m.Events(""); len(got) != 2 || got[0].ID != "b" {
		t.Fatalf("events %+v", got)
	}
	if got := m.Events("lock"); len(got) != 1 || got[0].ID != "c" {
		t.Fatalf("filtered %+v", got)
	}

	t0 := time.Unix(100, 0)
	m.SaveBookmark(ctx, contracts.Bookmark{ID: "2", SessionID: "s", TS: t0.Add(time.Second)})
	m.SaveBookmark(ctx, contracts.Bookmark{ID: "1", SessionID: "s", TS: t0})
	bs, _ := m.ListBookmarks(ctx, "s")
	if len(bs) != 2 || bs[0].ID != "1" {
		t.Fatalf("bookmarks %+v", bs)
	}
	if bs, _ := m.ListBookmarks(ctx, "none"); len(bs) != 0 {
		t.Fatal("unexpected bookmarks")
	}

	if _, err := m.GetSession(ctx, "x"); err == nil {
		t.Fatal("want not found")
	}
	m.SaveSession(ctx, SessionRecord{ID: "x", LogKey: "a1"})
	if r, err := m.GetSession(ctx, "x"); err != nil || r.LogKey != "a1" {
		t.Fatal(r, err)
	}

	if _, ok, _ := m.GetAgentCursor(ctx, "k"); ok {
		t.Fatal("cursor exists")
	}
	m.SetAgentCursor(ctx, "k", AgentCursor{Seq: 42})
	if v, ok, _ := m.GetAgentCursor(ctx, "k"); !ok || v.Seq != 42 {
		t.Fatal(v, ok)
	}
}
