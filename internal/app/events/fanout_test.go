package events

import (
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestFanout(t *testing.T) {
	s := NewMemStore(Options{Capacity: 1})
	sub, err := s.Subscribe(Filter{Categories: []string{"usb"}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	s.Fanout(contracts.Event{ID: "ev_custom", Category: "usb", Type: "usb.added"})
	s.Fanout(contracts.Event{ID: "ev_other", Category: "health", Type: "health.ok"})
	s.Fanout(contracts.Event{ID: "ev_drop", Category: "usb", Type: "usb.removed"})
	if got := <-sub.C(); got.ID != "ev_custom" {
		t.Fatalf("got %s", got.ID)
	}
	if sub.Dropped() != 1 {
		t.Fatalf("dropped %d", sub.Dropped())
	}
	if st := s.Stats(); st.Stored != 0 || st.Published != 0 {
		t.Fatalf("fanout must not store: %+v", st)
	}
}
