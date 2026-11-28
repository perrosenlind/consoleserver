package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

func openDB(t *testing.T) *db.DB {
	t.Helper()
	d, err := db.Open(context.Background(), db.Options{DSN: filepath.Join(t.TempDir(), "csd.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// conformance runs the same scenario against every Store implementation.
func conformance(t *testing.T, s Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	if err := s.AppendEvent(ctx, contracts.Event{ID: "ev_abc", Category: "audit", Type: "session.opened", TS: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveBookmark(ctx, contracts.Bookmark{ID: "bm_2", SessionID: "s1", TS: now.Add(time.Second), CreatedBy: contracts.SourceWeb}); err != nil {
		t.Fatal(err)
	}
	_ = s.SaveBookmark(ctx, contracts.Bookmark{ID: "bm_1", SessionID: "s1", TS: now, CreatedBy: contracts.SourceMCP})
	bs, err := s.ListBookmarks(ctx, "s1")
	if err != nil || len(bs) != 2 || bs[0].ID != "bm_1" {
		t.Fatalf("%+v %v", bs, err)
	}
	if _, err := s.GetSession(ctx, "nope"); err == nil {
		t.Fatal("want not found")
	}
	open := SessionRecord{ID: "s1", Kind: contracts.KindSerial, Target: "01ADAPTER", Title: "CONSOLE-01", LogKey: "01ADAPTER",
		State: StateSuspended, TXMode: contracts.TXReadOnly, HeadSeq: 42, CreatedAt: now}
	if err := s.SaveSession(ctx, open); err != nil {
		t.Fatal(err)
	}
	closedAt := now.Add(time.Minute)
	if err := s.SaveSession(ctx, SessionRecord{ID: "s2", Kind: contracts.KindSSH, Target: "p", LogKey: "ssh-p",
		State: contracts.SessionClosed, CreatedAt: now.Add(time.Second), ClosedAt: &closedAt}); err != nil {
		t.Fatal(err)
	}
	r, err := s.GetSession(ctx, "s1")
	if err != nil || r.LogKey != "01ADAPTER" || r.HeadSeq != 42 || r.State != StateSuspended || r.TXMode != contracts.TXReadOnly || r.ClosedAt != nil {
		t.Fatalf("%+v %v", r, err)
	}
	r2, err := s.GetSession(ctx, "s2")
	if err != nil || r2.ClosedAt == nil || !r2.ClosedAt.Equal(closedAt) || r2.LogKey != "ssh-p" {
		t.Fatalf("%+v %v", r2, err)
	}
	openList, err := s.ListOpenSessions(ctx)
	if err != nil || len(openList) != 1 || openList[0].ID != "s1" {
		t.Fatalf("%+v %v", openList, err)
	}
	if _, ok, err := s.GetAgentCursor(ctx, "usb-serial:0403:6001:FT000001"); ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := s.SetAgentCursor(ctx, "usb-serial:0403:6001:FT000001", AgentCursor{Epoch: "e1", Seq: 99}); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := s.GetAgentCursor(ctx, "usb-serial:0403:6001:FT000001"); !ok || err != nil || v != (AgentCursor{Epoch: "e1", Seq: 99}) {
		t.Fatal(v, ok, err)
	}
}

func TestConformanceMemory(t *testing.T) { conformance(t, NewMemory()) }

func TestConformanceDB(t *testing.T) {
	d := openDB(t)
	conformance(t, NewDB(d))
	page, err := d.Events().List(context.Background(), db.EventFilter{})
	if err != nil || len(page.Items) != 1 || strings.HasPrefix(page.Items[0].ID, "ev_") {
		t.Fatalf("event ids must be ULIDs: %+v %v", page.Items, err)
	}
}

func TestDBErrors(t *testing.T) {
	d := openDB(t)
	s := NewDB(d)
	ctx := context.Background()
	if err := s.AppendEvent(ctx, contracts.Event{}); err == nil {
		t.Fatal("event without category")
	}
	d.Close()
	if _, _, err := s.GetAgentCursor(ctx, "k"); err == nil {
		t.Fatal("closed db")
	}
	if _, err := s.ListOpenSessions(ctx); err == nil {
		t.Fatal("closed db")
	}
	if err := s.SaveSession(ctx, SessionRecord{ID: "x"}); err == nil {
		t.Fatal("closed db")
	}
}
