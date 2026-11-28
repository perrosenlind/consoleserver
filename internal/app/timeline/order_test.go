package timeline

import (
	"context"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Events whose publish (ID) order is the reverse of their TS order must all
// appear exactly once, in TS order, across small pages.
func TestEventSourceOutOfOrderTimestamps(t *testing.T) {
	store := events.NewMemStore(events.Options{})
	base := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	for i := 39; i >= 0; i-- { // newest TS published first
		if _, err := store.Publish(context.Background(), contracts.Event{Type: "x", TS: base.Add(time.Duration(i) * time.Second)}); err != nil {
			t.Fatal(err)
		}
	}
	tl := New(EventSource{Store: store})
	for _, desc := range []bool{false, true} {
		seen := map[string]bool{}
		var last time.Time
		cursor := ""
		for pages := 0; pages < 100; pages++ {
			page, err := tl.Query(context.Background(), Query{From: base, To: base.Add(time.Minute), Limit: 1, Desc: desc, Cursor: cursor})
			if err != nil {
				t.Fatal(err)
			}
			for _, it := range page.Items {
				if seen[it.ID] {
					t.Fatalf("duplicate %s", it.ID)
				}
				if !last.IsZero() && ((desc && it.TS.After(last)) || (!desc && it.TS.Before(last))) {
					t.Fatalf("order broken desc=%v", desc)
				}
				seen[it.ID], last = true, it.TS
			}
			if page.NextCursor == "" {
				break
			}
			cursor = page.NextCursor
		}
		if len(seen) != 40 {
			t.Fatalf("desc=%v: saw %d of 40", desc, len(seen))
		}
	}
}
