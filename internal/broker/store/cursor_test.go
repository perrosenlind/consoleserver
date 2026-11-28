package store

import (
	"context"
	"testing"
)

// Cursors written before ring epochs were tracked are bare numbers; they
// decode as a cursor with an unknown epoch. Corrupt values are errors.
func TestDBAgentCursorLegacyAndCorrupt(t *testing.T) {
	d := openDB(t)
	s := NewDB(d)
	ctx := context.Background()
	if err := d.Settings().Set(ctx, CursorKeyPrefix+"legacy", uint64(77)); err != nil {
		t.Fatal(err)
	}
	c, ok, err := s.GetAgentCursor(ctx, "legacy")
	if err != nil || !ok || c != (AgentCursor{Seq: 77}) {
		t.Fatalf("%+v %v %v", c, ok, err)
	}
	if err := d.Settings().Set(ctx, CursorKeyPrefix+"bad", "not-a-cursor"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.GetAgentCursor(ctx, "bad"); err == nil {
		t.Fatal("corrupt cursor must fail")
	}
	// Round trip of the new format.
	_ = s.SetAgentCursor(ctx, "k", AgentCursor{Epoch: "ab12", Seq: 5})
	var raw map[string]any
	if err := d.Settings().Get(ctx, CursorKeyPrefix+"k", &raw); err != nil || raw["epoch"] != "ab12" || raw["seq"] != float64(5) {
		t.Fatalf("stored format %v %v", raw, err)
	}
}
