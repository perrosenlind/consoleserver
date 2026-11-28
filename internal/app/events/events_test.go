package events

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// fakeClock is a settable clock.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func isCode(err error, code contracts.ErrorCode) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) && ce.Code == code
}

func mustPublish(t *testing.T, s *MemStore, ev contracts.Event) contracts.Event {
	t.Helper()
	out, err := s.Publish(context.Background(), ev)
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	return out
}

func TestSeverity(t *testing.T) {
	cases := []struct {
		s     string
		rank  int
		valid bool
	}{
		{"debug", 0, true}, {"info", 1, true}, {"notice", 2, true}, {"warning", 3, true},
		{"error", 4, true}, {"critical", 5, true}, {"CRITICAL", 5, false}, {"bogus", 1, false}, {"", 1, false},
	}
	for _, c := range cases {
		if got := SeverityRank(c.s); got != c.rank {
			t.Errorf("SeverityRank(%q)=%d want %d", c.s, got, c.rank)
		}
		if got := ValidSeverity(c.s); got != c.valid {
			t.Errorf("ValidSeverity(%q)=%v", c.s, got)
		}
	}
}

func TestIDFormatParse(t *testing.T) {
	for _, seq := range []uint64{0, 1, 42, 1 << 40, ^uint64(0)} {
		id := FormatID(seq)
		if len(id) != 19 {
			t.Errorf("FormatID(%d)=%q not fixed width", seq, id)
		}
		got, ok := ParseID(id)
		if !ok || got != seq {
			t.Errorf("ParseID(%q)=%d,%v", id, got, ok)
		}
	}
	if FormatID(9) >= FormatID(10) || FormatID(255) >= FormatID(256) {
		t.Error("IDs must sort lexicographically by seq")
	}
	for _, bad := range []string{"", "ev_", "ev_zz", "xx_0000000000000001", "0000000000000001"} {
		if _, ok := ParseID(bad); ok {
			t.Errorf("ParseID(%q) should fail", bad)
		}
	}
}

func TestFilterMatch(t *testing.T) {
	ev := contracts.Event{ID: "ev_1", Severity: "warning", Category: "trigger", Type: "trigger.fired",
		Message: "Kernel PANIC on FGT-A", SessionID: "s1", AdapterID: "a1", DeviceID: "d1", Source: contracts.SourceTrigger}
	cases := []struct {
		name string
		f    Filter
		want bool
	}{
		{"empty", Filter{}, true},
		{"category hit", Filter{Categories: []string{"health", "trigger"}}, true},
		{"category miss", Filter{Categories: []string{"health"}}, false},
		{"type exact", Filter{Types: []string{"trigger.fired"}}, true},
		{"type prefix", Filter{Types: []string{"trigger.*"}}, true},
		{"type star all", Filter{Types: []string{"*"}}, true},
		{"type miss", Filter{Types: []string{"trigger.incident", "health.*"}}, false},
		{"type exact not prefix", Filter{Types: []string{"trigger"}}, false},
		{"min sev equal", Filter{MinSeverity: "warning"}, true},
		{"min sev lower", Filter{MinSeverity: "info"}, true},
		{"min sev higher", Filter{MinSeverity: "error"}, false},
		{"session hit", Filter{SessionID: "s1"}, true},
		{"session miss", Filter{SessionID: "s2"}, false},
		{"adapter miss", Filter{AdapterID: "a2"}, false},
		{"adapter hit", Filter{AdapterID: "a1"}, true},
		{"device miss", Filter{DeviceID: "d2"}, false},
		{"device hit", Filter{DeviceID: "d1"}, true},
		{"source hit", Filter{Sources: []contracts.Source{contracts.SourceWeb, contracts.SourceTrigger}}, true},
		{"source miss", Filter{Sources: []contracts.Source{contracts.SourceWeb}}, false},
		{"text message ci", Filter{Text: "kernel panic"}, true},
		{"text type", Filter{Text: "FIRED"}, true},
		{"text miss", Filter{Text: "reboot"}, false},
		{"combined", Filter{Categories: []string{"trigger"}, MinSeverity: "notice", SessionID: "s1", Text: "fgt"}, true},
		{"combined one miss", Filter{Categories: []string{"trigger"}, SessionID: "s1", DeviceID: "x"}, false},
	}
	for _, c := range cases {
		if got := c.f.Match(ev); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestPublishValidationAndDefaults(t *testing.T) {
	clk := &fakeClock{now: t0}
	s := NewMemStore(Options{Now: clk.Now})
	ctx := context.Background()
	if _, err := s.Publish(ctx, contracts.Event{}); !isCode(err, contracts.ErrInvalid) {
		t.Fatalf("missing type: %v", err)
	}
	if _, err := s.Publish(ctx, contracts.Event{Type: "x", Severity: "loud"}); !isCode(err, contracts.ErrInvalid) {
		t.Fatalf("bad severity: %v", err)
	}
	ev := mustPublish(t, s, contracts.Event{Type: "x", ID: "caller-chosen"})
	if ev.ID != FormatID(1) || ev.Severity != "info" || !ev.TS.Equal(t0) {
		t.Fatalf("defaults not applied: %+v", ev)
	}
	loc := time.FixedZone("x", 3600)
	ev = mustPublish(t, s, contracts.Event{Type: "x", TS: time.Date(2026, 1, 1, 1, 0, 0, 0, loc)})
	if ev.TS.Location() != time.UTC || !ev.TS.Equal(t0) || ev.ID != FormatID(2) {
		t.Fatalf("TS not normalised: %+v", ev)
	}
	st := s.Stats()
	if st.Stored != 2 || st.Published != 2 || st.Capacity != 10000 || st.Subscribers != 0 {
		t.Fatalf("stats %+v", st)
	}
}

func TestNewMemStoreDefaults(t *testing.T) {
	s := NewMemStore(Options{})
	if s.opts.Capacity != 10000 || s.opts.MaxSubscribers != 64 || s.opts.Now == nil {
		t.Fatalf("%+v", s.opts)
	}
}

func TestCapacityEvictionAndOnEvict(t *testing.T) {
	var mu sync.Mutex
	var evicted []string
	s := NewMemStore(Options{Capacity: 3, OnEvict: func(evs []contracts.Event) {
		mu.Lock()
		defer mu.Unlock()
		for _, e := range evs {
			evicted = append(evicted, e.ID)
		}
	}})
	ctx := context.Background()
	var ids []string
	for i := 0; i < 5; i++ {
		ids = append(ids, mustPublish(t, s, contracts.Event{Type: "t", Message: fmt.Sprint(i)}).ID)
	}
	mu.Lock()
	if fmt.Sprint(evicted) != fmt.Sprint(ids[:2]) {
		t.Fatalf("evicted %v want %v", evicted, ids[:2])
	}
	mu.Unlock()
	if s.Stats().Stored != 3 {
		t.Fatalf("stored %d", s.Stats().Stored)
	}
	// Get across eviction
	for i, id := range ids {
		ev, err := s.Get(ctx, id)
		if i < 2 {
			if !isCode(err, contracts.ErrNotFound) {
				t.Errorf("evicted %s still found", id)
			}
			continue
		}
		if err != nil || ev.Message != fmt.Sprint(i) {
			t.Errorf("Get(%s)=%+v,%v", id, ev, err)
		}
	}
	for _, bad := range []string{"garbage", FormatID(99), FormatID(0)} {
		if _, err := s.Get(ctx, bad); !isCode(err, contracts.ErrNotFound) {
			t.Errorf("Get(%s): %v", bad, err)
		}
	}
	empty := NewMemStore(Options{Capacity: 2})
	if _, err := empty.Get(ctx, FormatID(1)); !isCode(err, contracts.ErrNotFound) {
		t.Error("empty store Get")
	}
}

func TestMaxAgeAndPrune(t *testing.T) {
	clk := &fakeClock{now: t0}
	var mu sync.Mutex
	n := 0
	s := NewMemStore(Options{MaxAge: time.Minute, Now: clk.Now, OnEvict: func(evs []contracts.Event) {
		mu.Lock()
		n += len(evs)
		mu.Unlock()
	}})
	ctx := context.Background()
	mustPublish(t, s, contracts.Event{Type: "a"})
	clk.Add(30 * time.Second)
	mustPublish(t, s, contracts.Event{Type: "b"})
	clk.Add(45 * time.Second) // "a" is now 75s old
	mustPublish(t, s, contracts.Event{Type: "c"})
	if s.Stats().Stored != 2 {
		t.Fatalf("MaxAge prune: stored %d", s.Stats().Stored)
	}
	got, err := s.Prune(ctx, clk.Now().Add(time.Second))
	if err != nil || got != 2 || s.Stats().Stored != 0 {
		t.Fatalf("Prune=%d,%v stored %d", got, err, s.Stats().Stored)
	}
	if got, _ := s.Prune(ctx, clk.Now()); got != 0 {
		t.Fatal("second prune should be 0")
	}
	mu.Lock()
	defer mu.Unlock()
	if n != 3 {
		t.Fatalf("OnEvict saw %d", n)
	}
	// Prune without hook
	s2 := NewMemStore(Options{})
	mustPublish(t, s2, contracts.Event{Type: "x", TS: t0})
	if got, _ := s2.Prune(ctx, t0.Add(time.Second)); got != 1 {
		t.Fatal("prune without hook")
	}
}

func seed(t *testing.T) (*MemStore, []contracts.Event) {
	t.Helper()
	s := NewMemStore(Options{})
	var out []contracts.Event
	for i := 0; i < 10; i++ {
		cat := "health"
		if i%2 == 0 {
			cat = "trigger"
		}
		sev := "info"
		if i >= 7 {
			sev = "error"
		}
		out = append(out, mustPublish(t, s, contracts.Event{Type: cat + ".x", Category: cat, Severity: sev,
			TS: t0.Add(time.Duration(i) * time.Minute), Message: fmt.Sprintf("msg %d", i), SessionID: fmt.Sprintf("s%d", i%3),
			Data: map[string]any{"i": i}}))
	}
	return s, out
}

func ids(evs []contracts.Event) string {
	var s []string
	for _, e := range evs {
		n, _ := ParseID(e.ID)
		s = append(s, fmt.Sprint(n))
	}
	return fmt.Sprint(s)
}

func TestQuery(t *testing.T) {
	s, evs := seed(t)
	ctx := context.Background()
	cases := []struct {
		name string
		q    Query
		want string
		next bool
	}{
		{"all", Query{}, "[1 2 3 4 5 6 7 8 9 10]", false},
		{"desc", Query{Desc: true, Limit: 3}, "[10 9 8]", true},
		{"range", Query{From: t0.Add(2 * time.Minute), To: t0.Add(5 * time.Minute)}, "[3 4 5]", false},
		{"category", Query{Filter: Filter{Categories: []string{"trigger"}}}, "[1 3 5 7 9]", false},
		{"severity", Query{Filter: Filter{MinSeverity: "error"}}, "[8 9 10]", false},
		{"text", Query{Filter: Filter{Text: "MSG 4"}}, "[5]", false},
		{"session", Query{Filter: Filter{SessionID: "s0"}}, "[1 4 7 10]", false},
		{"since", Query{Since: evs[6].ID}, "[8 9 10]", false},
		{"since desc", Query{Since: evs[2].ID, Desc: true}, "[2 1]", false},
		{"limit", Query{Limit: 4}, "[1 2 3 4]", true},
		{"limit exact", Query{Limit: 10}, "[1 2 3 4 5 6 7 8 9 10]", false},
		{"since+cursor asc takes max", Query{Since: evs[1].ID, Cursor: evs[5].ID}, "[7 8 9 10]", false},
		{"since+cursor desc takes min", Query{Since: evs[8].ID, Cursor: evs[3].ID, Desc: true}, "[3 2 1]", false},
	}
	for _, c := range cases {
		p, err := s.Query(ctx, c.q)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := ids(p.Items); got != c.want || (p.NextCursor != "") != c.next {
			t.Errorf("%s: got %s next=%q want %s next=%v", c.name, got, p.NextCursor, c.want, c.next)
		}
	}
	for _, q := range []Query{{Since: "bad"}, {Cursor: "ev_xyz"}, {Filter: Filter{MinSeverity: "nope"}}} {
		if _, err := s.Query(ctx, q); !isCode(err, contracts.ErrInvalid) {
			t.Errorf("%+v: want invalid, got %v", q, err)
		}
	}
	// Limit clamp
	big := NewMemStore(Options{Capacity: 1500})
	for i := 0; i < 1200; i++ {
		mustPublish(t, big, contracts.Event{Type: "x"})
	}
	p, _ := big.Query(ctx, Query{Limit: 5000})
	if len(p.Items) != 1000 || p.NextCursor == "" {
		t.Fatalf("clamp: %d", len(p.Items))
	}
	// returned events are copies
	p, _ = s.Query(ctx, Query{Limit: 1})
	p.Items[0].Data["i"] = "mutated"
	again, _ := s.Get(ctx, p.Items[0].ID)
	if again.Data["i"] != 0 {
		t.Fatal("Query must return copies of Data")
	}
}

func TestQueryPagination(t *testing.T) {
	s, _ := seed(t)
	ctx := context.Background()
	for _, desc := range []bool{false, true} {
		var all []contracts.Event
		q := Query{Limit: 3, Desc: desc, Filter: Filter{Categories: []string{"trigger", "health"}}}
		for i := 0; i < 10; i++ {
			p, err := s.Query(ctx, q)
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, p.Items...)
			if p.NextCursor == "" {
				break
			}
			q.Cursor = p.NextCursor
		}
		want := "[1 2 3 4 5 6 7 8 9 10]"
		if desc {
			want = "[10 9 8 7 6 5 4 3 2 1]"
		}
		if ids(all) != want {
			t.Errorf("desc=%v: %s", desc, ids(all))
		}
	}
}

func TestSubscriptionBackpressure(t *testing.T) {
	s := NewMemStore(Options{})
	slow, err := s.Subscribe(Filter{}, 2)
	if err != nil {
		t.Fatal(err)
	}
	fast, _ := s.Subscribe(Filter{}, 0) // default 64
	filtered, _ := s.Subscribe(Filter{Categories: []string{"health"}}, 1)
	done := make(chan struct{})
	go func() {
		for i := 0; i < 10; i++ {
			mustPublish(t, s, contracts.Event{Type: "x", Category: "trigger"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("publisher blocked on slow subscriber")
	}
	if slow.Dropped() != 8 || len(slow.C()) != 2 {
		t.Fatalf("slow dropped=%d buffered=%d", slow.Dropped(), len(slow.C()))
	}
	if fast.Dropped() != 0 || len(fast.C()) != 10 {
		t.Fatalf("fast dropped=%d buffered=%d", fast.Dropped(), len(fast.C()))
	}
	if filtered.Dropped() != 0 || len(filtered.C()) != 0 {
		t.Fatal("filter not applied to subscription")
	}
	if st := s.Stats(); st.Dropped != 8 || st.Subscribers != 3 {
		t.Fatalf("stats %+v", st)
	}
	ev := <-slow.C()
	if n, _ := ParseID(ev.ID); n != 1 {
		t.Fatalf("first delivered %s", ev.ID)
	}
	// delivered events are copies
	mustPublish(t, s, contracts.Event{Type: "y", Category: "health", Data: map[string]any{"k": "v"}})
	got := <-filtered.C()
	got.Data["k"] = "changed"
	stored, _ := s.Get(context.Background(), got.ID)
	if stored.Data["k"] != "v" {
		t.Fatal("subscriber shares Data with store")
	}
	slow.Close()
	slow.Close() // idempotent
	if _, ok := <-drain(slow.C()); ok {
		t.Fatal("channel should be closed")
	}
	mustPublish(t, s, contracts.Event{Type: "after-close"}) // must not panic
	if s.Stats().Subscribers != 2 {
		t.Fatal("close should unregister")
	}
	fast.Close()
	filtered.Close()
}

// drain empties a closed channel and returns it for a final receive.
func drain(c <-chan contracts.Event) <-chan contracts.Event {
	for range c {
	}
	return c
}

func TestSubscribeLimits(t *testing.T) {
	s := NewMemStore(Options{MaxSubscribers: 2})
	a, _ := s.Subscribe(Filter{}, 99999)
	if cap(a.ch) != 4096 {
		t.Fatalf("buffer not clamped: %d", cap(a.ch))
	}
	b, _ := s.Subscribe(Filter{}, -1)
	if cap(b.ch) != 64 {
		t.Fatalf("default buffer %d", cap(b.ch))
	}
	if _, err := s.Subscribe(Filter{}, 1); !isCode(err, contracts.ErrResourceLimit) {
		t.Fatalf("want resource_limit, got %v", err)
	}
	a.Close()
	c, err := s.Subscribe(Filter{}, 1)
	if err != nil {
		t.Fatalf("slot should be free after close: %v", err)
	}
	b.Close()
	c.Close()
}

func TestConcurrentPublishSubscribe(t *testing.T) {
	s := NewMemStore(Options{Capacity: 50})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_, _ = s.Publish(context.Background(), contracts.Event{Type: "x"})
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				sub, err := s.Subscribe(Filter{}, 4)
				if err == nil {
					_, _ = s.Query(context.Background(), Query{Limit: 10})
					sub.Close()
				}
			}
		}()
	}
	wg.Wait()
	if s.Stats().Published != 400 || s.Stats().Stored != 50 {
		t.Fatalf("%+v", s.Stats())
	}
}

func TestCloneEventNilData(t *testing.T) {
	ev := cloneEvent(contracts.Event{ID: "x"})
	if ev.Data != nil {
		t.Fatal("nil data should stay nil")
	}
}
