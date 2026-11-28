package timeline

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/app/trigger"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// fakeSource honours the Source contract over a fixed item list.
type fakeSource struct {
	kind  Kind
	items []Item
	err   error
	calls int
	lastQ Query
}

func (f *fakeSource) Kind() Kind { return f.kind }
func (f *fakeSource) Fetch(_ context.Context, q Query) ([]Item, error) {
	f.calls++
	f.lastQ = q
	if f.err != nil {
		return nil, f.err
	}
	var out []Item
	for _, it := range f.items {
		if !q.From.IsZero() && it.TS.Before(q.From) {
			continue
		}
		if !it.TS.Before(q.To) {
			continue
		}
		out = append(out, it)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if q.Desc {
			return out[i].TS.After(out[j].TS)
		}
		return out[i].TS.Before(out[j].TS)
	})
	if len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out, nil
}

func newTL(srcs ...Source) *Timeline {
	tl := New(srcs...)
	tl.now = func() time.Time { return t0.Add(24 * time.Hour) }
	return tl
}

func at(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }

func keys(items []Item) string {
	var s []string
	for _, it := range items {
		s = append(s, string(it.Kind)[:1]+it.ID)
	}
	return strings.Join(s, ",")
}

func TestMergeOrderingWithTies(t *testing.T) {
	ev := &fakeSource{kind: KindEvent, items: []Item{{TS: at(1), ID: "b"}, {TS: at(1), ID: "a"}, {TS: at(3), ID: "c"}}}
	bm := &fakeSource{kind: KindBookmark, items: []Item{{TS: at(1), ID: "z"}, {TS: at(2), ID: "y"}}}
	sl := &fakeSource{kind: KindSyslog, items: []Item{{TS: at(0), ID: "s0"}, {TS: at(3), ID: "s3"}}}
	tl := newTL(ev, bm, sl, nil)
	p, err := tl.Query(context.Background(), Query{})
	if err != nil {
		t.Fatal(err)
	}
	// ties ordered by kind then id: bookmark < event < syslog
	if got, want := keys(p.Items), "ss0,bz,ea,eb,by,ec,ss3"; got != want {
		t.Fatalf("asc got %s want %s", got, want)
	}
	if p.NextCursor != "" {
		t.Fatal("no next cursor expected")
	}
	p, _ = tl.Query(context.Background(), Query{Desc: true})
	if got, want := keys(p.Items), "ss3,ec,by,eb,ea,bz,ss0"; got != want {
		t.Fatalf("desc got %s want %s", got, want)
	}
	// Kind is forced to the source kind
	for _, it := range p.Items {
		if it.Kind == "" {
			t.Fatal("kind not set")
		}
	}
}

func buildSources(n int) ([]*fakeSource, []Item) {
	kinds := []Kind{KindEvent, KindBookmark, KindSyslog}
	var srcs []*fakeSource
	var all []Item
	for k, kind := range kinds {
		fs := &fakeSource{kind: kind}
		for i := 0; i < n; i++ {
			// many shared timestamps: every 3 items share a second across sources
			it := Item{TS: at(i / 3), ID: fmt.Sprintf("%02d-%03d", k, i), Kind: kind}
			fs.items = append(fs.items, it)
			all = append(all, it)
		}
		srcs = append(srcs, fs)
	}
	return srcs, all
}

func TestCursorPaginationNoDupNoMiss(t *testing.T) {
	srcs, all := buildSources(60)
	tl := newTL(srcs[0], srcs[1], srcs[2])
	for _, desc := range []bool{false, true} {
		for _, limit := range []int{1, 4, 7, 50, 1000} {
			want := append([]Item(nil), all...)
			sort.Slice(want, func(i, j int) bool {
				if desc {
					return less(want[j], want[i])
				}
				return less(want[i], want[j])
			})
			var got []Item
			q := Query{Limit: limit, Desc: desc}
			for pages := 0; pages < 500; pages++ {
				p, err := tl.Query(context.Background(), q)
				if err != nil {
					t.Fatal(err)
				}
				if len(p.Items) > limit {
					t.Fatalf("page larger than limit")
				}
				got = append(got, p.Items...)
				if p.NextCursor == "" {
					break
				}
				q.Cursor = p.NextCursor
			}
			if keys(got) != keys(want) {
				t.Fatalf("desc=%v limit=%d: mismatch\n got %d items\nwant %d items", desc, limit, len(got), len(want))
			}
		}
	}
}

func TestDefaultKindsAndSelection(t *testing.T) {
	con := &fakeSource{kind: KindConsole, items: []Item{{TS: at(1), ID: "c"}}}
	ev := &fakeSource{kind: KindEvent, items: []Item{{TS: at(2), ID: "e"}}}
	tl := newTL(con, ev)
	if fmt.Sprint(tl.Kinds()) != "[console event]" {
		t.Fatalf("kinds %v", tl.Kinds())
	}
	p, _ := tl.Query(context.Background(), Query{})
	if keys(p.Items) != "ee" || con.calls != 0 {
		t.Fatalf("console must be opt-in: %s calls=%d", keys(p.Items), con.calls)
	}
	p, _ = tl.Query(context.Background(), Query{Kinds: []Kind{KindConsole, KindSyslog}})
	if keys(p.Items) != "cc" {
		t.Fatalf("explicit kinds: %s", keys(p.Items))
	}
}

func TestQueryFiltersAndLimits(t *testing.T) {
	ev := &fakeSource{kind: KindEvent, items: []Item{
		{TS: at(1), ID: "1", Title: "trigger.fired", Text: "Kernel PANIC"},
		{TS: at(2), ID: "2", Title: "health", Text: "ok"},
	}}
	tl := newTL(ev)
	ctx := context.Background()
	p, _ := tl.Query(ctx, Query{Text: "panic"})
	if keys(p.Items) != "e1" {
		t.Fatalf("text: %s", keys(p.Items))
	}
	p, _ = tl.Query(ctx, Query{Text: "HEALTH"})
	if keys(p.Items) != "e2" {
		t.Fatalf("text title: %s", keys(p.Items))
	}
	// limit default/clamp is passed to sources with overhead
	_, _ = tl.Query(ctx, Query{})
	if ev.lastQ.Limit != 216 || ev.lastQ.To.IsZero() {
		t.Fatalf("default limit/to: %+v", ev.lastQ)
	}
	_, _ = tl.Query(ctx, Query{Limit: 99999})
	if ev.lastQ.Limit != 1016 {
		t.Fatalf("clamp: %d", ev.lastQ.Limit)
	}
	// empty window
	p, err := tl.Query(ctx, Query{From: at(5), To: at(5)})
	if err != nil || len(p.Items) != 0 || p.Items == nil {
		t.Fatalf("empty window: %+v %v", p, err)
	}
	// range
	p, _ = tl.Query(ctx, Query{From: at(2), To: at(3)})
	if keys(p.Items) != "e2" {
		t.Fatalf("range: %s", keys(p.Items))
	}
}

func TestInvalidCursorAndSourceError(t *testing.T) {
	tl := newTL(&fakeSource{kind: KindEvent})
	ctx := context.Background()
	var ce *contracts.Error
	for _, c := range []string{"!!!", base64.RawURLEncoding.EncodeToString([]byte("nopipes")),
		base64.RawURLEncoding.EncodeToString([]byte("x|event|id"))} {
		_, err := tl.Query(ctx, Query{Cursor: c})
		if !errors.As(err, &ce) || ce.Code != contracts.ErrInvalid {
			t.Errorf("cursor %q: %v", c, err)
		}
	}
	boom := errors.New("disk on fire")
	tl = newTL(&fakeSource{kind: KindSyslog, err: boom})
	if _, err := tl.Query(ctx, Query{}); !errors.Is(err, boom) || !strings.Contains(err.Error(), "syslog") {
		t.Fatalf("source error: %v", err)
	}
}

func TestCursorRoundTrip(t *testing.T) {
	it := Item{TS: at(7).Add(123), Kind: KindSyslog, ID: "a|b"}
	c, err := decodeCursor(encodeCursor(it))
	if err != nil || c.ts != it.TS.UnixNano() || c.kind != KindSyslog || c.id != "a|b" {
		t.Fatalf("%+v %v", c, err)
	}
	if !afterCursor(Item{TS: it.TS, Kind: KindSyslog, ID: "a|c"}, c, false) ||
		afterCursor(Item{TS: it.TS, Kind: KindSyslog, ID: "a|b"}, c, false) ||
		!afterCursor(Item{TS: it.TS, Kind: KindEvent, ID: "z"}, c, true) {
		t.Fatal("afterCursor")
	}
}

func TestAnyMatch(t *testing.T) {
	if !anyMatch(nil, "x") || !anyMatch([]string{"a", "x"}, "x") || anyMatch([]string{"a"}, "x") {
		t.Fatal("anyMatch")
	}
}

// --- adapters ----------------------------------------------------------------

func TestEventSource(t *testing.T) {
	store := events.NewMemStore(events.Options{Capacity: 3000})
	ctx := context.Background()
	pub := func(cat, sid, dev string, sec int) {
		if _, err := store.Publish(ctx, contracts.Event{Type: cat + ".x", Category: cat, SessionID: sid, DeviceID: dev,
			TS: at(sec), Message: "m", Severity: "warning", Source: contracts.SourceTrigger}); err != nil {
			t.Fatal(err)
		}
	}
	pub("trigger", "s1", "d1", 1)
	pub("notify", "s1", "d1", 2)
	pub("health", "s2", "d2", 3)
	src := EventSource{Store: store, ExcludeCategories: []string{"notify"}}
	if src.Kind() != KindEvent {
		t.Fatal("kind")
	}
	items, err := src.Fetch(ctx, Query{To: at(100), Limit: 10})
	if err != nil || len(items) != 2 {
		t.Fatalf("exclude: %d %v", len(items), err)
	}
	it := items[0]
	if it.Title != "trigger.x" || it.Text != "m" || it.Severity != "warning" || it.SessionID != "s1" ||
		it.Data["category"] != "trigger" || it.Data["source"] != contracts.SourceTrigger {
		t.Fatalf("mapping %+v", it)
	}
	items, _ = src.Fetch(ctx, Query{To: at(100), Limit: 10, SessionIDs: []string{"s2"}})
	if len(items) != 1 || items[0].SessionID != "s2" {
		t.Fatalf("session filter %+v", items)
	}
	items, _ = src.Fetch(ctx, Query{To: at(100), Limit: 10, DeviceIDs: []string{"d1"}})
	if len(items) != 1 {
		t.Fatalf("device filter %+v", items)
	}
	items, _ = src.Fetch(ctx, Query{To: at(100), Limit: 10, Desc: true})
	if items[0].SessionID != "s2" {
		t.Fatal("desc order")
	}
	// multi-page fetch: more than one events page (1000) of matching items
	for i := 0; i < 1500; i++ {
		pub("trigger", "s3", "", 10)
	}
	items, _ = src.Fetch(ctx, Query{To: at(100), Limit: 1200, SessionIDs: []string{"s3"}})
	if len(items) < 1200 {
		t.Fatalf("paging: %d", len(items))
	}
	// error propagation
	if _, err := src.Fetch(ctx, Query{Limit: 1, From: at(1), To: at(2)}); err != nil {
		t.Fatal(err)
	}
	bad := EventSource{Store: errStore{store}}
	if _, err := bad.Fetch(ctx, Query{Limit: 1}); err == nil {
		t.Fatal("want error")
	}
}

type errStore struct{ events.EventStore }

func (errStore) Query(context.Context, events.Query) (contracts.Page[contracts.Event], error) {
	return contracts.Page[contracts.Event]{}, errors.New("db down")
}

type fakeBookmarks struct {
	bms []contracts.Bookmark
	err error
}

func (f fakeBookmarks) ListBookmarks(_ context.Context, from, to time.Time, sids []string, limit int) ([]contracts.Bookmark, error) {
	return f.bms, f.err
}

func TestBookmarkSource(t *testing.T) {
	loc := time.FixedZone("x", 7200)
	src := BookmarkSource{Lister: fakeBookmarks{bms: []contracts.Bookmark{
		{ID: "b1", SessionID: "s1", AdapterID: "a1", TS: at(1).In(loc), Comment: "HA failover observed here", CreatedBy: contracts.SourceWeb},
		{ID: "b2", SessionID: "s2", TS: at(2)},
	}}}
	if src.Kind() != KindBookmark {
		t.Fatal("kind")
	}
	items, err := src.Fetch(context.Background(), Query{SessionIDs: []string{"s1"}})
	if err != nil || len(items) != 1 {
		t.Fatalf("%v %v", items, err)
	}
	it := items[0]
	if it.TS.Location() != time.UTC || it.Text != "HA failover observed here" || it.Title != "bookmark" ||
		it.AdapterID != "a1" || it.Data["created_by"] != contracts.SourceWeb {
		t.Fatalf("%+v", it)
	}
	if _, err := (BookmarkSource{Lister: fakeBookmarks{err: errors.New("x")}}).Fetch(context.Background(), Query{}); err == nil {
		t.Fatal("want error")
	}
}

type fakeSyslog struct {
	msgs []StoredSyslog
	err  error
}

func (f fakeSyslog) QuerySyslog(context.Context, time.Time, time.Time, []string, bool, int) ([]StoredSyslog, error) {
	return f.msgs, f.err
}

func TestSyslogSource(t *testing.T) {
	var msgs []StoredSyslog
	for sev := -1; sev <= 8; sev++ {
		msgs = append(msgs, StoredSyslog{ID: fmt.Sprint(sev), SyslogMessage: trigger.SyslogMessage{
			TS: at(sev + 1), Host: "192.0.2.1", Severity: sev, Facility: 4, App: "kernel", Msg: "m"}})
	}
	msgs = append(msgs, StoredSyslog{ID: "other", SyslogMessage: trigger.SyslogMessage{Host: "198.51.100.7", Severity: 6}})
	src := SyslogSource{Querier: fakeSyslog{msgs: msgs}}
	if src.Kind() != KindSyslog {
		t.Fatal("kind")
	}
	items, err := src.Fetch(context.Background(), Query{Hosts: []string{"192.0.2.1"}})
	if err != nil || len(items) != 10 {
		t.Fatalf("%d %v", len(items), err)
	}
	want := map[string]string{"-1": "info", "0": "critical", "1": "critical", "2": "critical", "3": "error",
		"4": "warning", "5": "notice", "6": "info", "7": "debug", "8": "info"}
	for _, it := range items {
		if it.Severity != want[it.ID] {
			t.Errorf("sev %s -> %s want %s", it.ID, it.Severity, want[it.ID])
		}
		if it.Title != "192.0.2.1 kernel" || it.Host != "192.0.2.1" || it.Data["facility"] != 4 {
			t.Errorf("mapping %+v", it)
		}
	}
	noApp := SyslogSource{Querier: fakeSyslog{msgs: []StoredSyslog{{ID: "x", SyslogMessage: trigger.SyslogMessage{Host: "h"}}}}}
	items, _ = noApp.Fetch(context.Background(), Query{})
	if items[0].Title != "h" {
		t.Fatalf("title %q", items[0].Title)
	}
	if _, err := (SyslogSource{Querier: fakeSyslog{err: errors.New("x")}}).Fetch(context.Background(), Query{}); err == nil {
		t.Fatal("want error")
	}
}

type fakeConsole struct {
	lines []ConsoleLine
	err   error
}

func (f fakeConsole) ConsoleLines(context.Context, time.Time, time.Time, []string, bool, int) ([]ConsoleLine, error) {
	return f.lines, f.err
}

func TestConsoleSource(t *testing.T) {
	long := strings.Repeat("x", 600)
	src := ConsoleSource{Summarizer: fakeConsole{lines: []ConsoleLine{
		{ID: "s1:1", TS: at(1), SessionID: "s1", AdapterID: "a1", Dir: "rx", Text: long},
		{ID: "s2:1", TS: at(1), SessionID: "s2", Dir: "tx", Text: "short"},
	}}}
	if src.Kind() != KindConsole {
		t.Fatal("kind")
	}
	items, err := src.Fetch(context.Background(), Query{})
	if err != nil || len(items) != 2 {
		t.Fatal(err)
	}
	if len(items[0].Text) != 512+len("…") || !strings.HasSuffix(items[0].Text, "…") || items[0].Title != "rx" {
		t.Fatalf("truncation %d", len(items[0].Text))
	}
	if items[1].Text != "short" {
		t.Fatal("short text changed")
	}
	items, _ = src.Fetch(context.Background(), Query{SessionIDs: []string{"s2"}})
	if len(items) != 1 || items[0].SessionID != "s2" {
		t.Fatal("session filter")
	}
	if _, err := (ConsoleSource{Summarizer: fakeConsole{err: errors.New("x")}}).Fetch(context.Background(), Query{}); err == nil {
		t.Fatal("want error")
	}
}

// --- HTTP ----------------------------------------------------------------------

func TestHTTP(t *testing.T) {
	ev := &fakeSource{kind: KindEvent, items: []Item{{TS: at(1), ID: "1", Title: "boot"}, {TS: at(2), ID: "2", Title: "panic"}}}
	con := &fakeSource{kind: KindConsole, items: []Item{{TS: at(1), ID: "c"}}}
	tl := newTL(ev, con)
	mux := http.NewServeMux()
	tl.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	get := func(q string) (int, contracts.Page[Item]) {
		resp, err := http.Get(srv.URL + "/api/v1/timeline" + q)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var p contracts.Page[Item]
		_ = json.NewDecoder(resp.Body).Decode(&p)
		return resp.StatusCode, p
	}
	cases := []struct {
		q    string
		code int
		want string
	}{
		{"", 200, "e1,e2"},
		{"?order=desc", 200, "e2,e1"},
		{"?kinds=console,event", 200, "cc,e1,e2"},
		{"?q=PANIC", 200, "e2"},
		{"?limit=1", 200, "e1"},
		{"?from=2026-01-01T00:00:02Z", 200, "e2"},
		{"?to=2026-01-01T00:00:02Z", 200, "e1"},
		{"?kinds=bogus", 400, ""},
		{"?from=bad", 400, ""},
		{"?to=bad", 400, ""},
		{"?limit=-3", 400, ""},
		{"?cursor=%21%21", 400, ""},
	}
	for _, c := range cases {
		code, p := get(c.q)
		if code != c.code || (code == 200 && keys(p.Items) != c.want) {
			t.Errorf("%s: %d %s want %d %s", c.q, code, keys(p.Items), c.code, c.want)
		}
	}
	// params forwarded to sources
	_, _ = get("?session_id=s1,s2&device_id=d1&host=192.0.2.1")
	if fmt.Sprint(ev.lastQ.SessionIDs) != "[s1 s2]" || fmt.Sprint(ev.lastQ.DeviceIDs) != "[d1]" || fmt.Sprint(ev.lastQ.Hosts) != "[192.0.2.1]" {
		t.Fatalf("params: %+v", ev.lastQ)
	}
	// cursor follow-up
	_, p := get("?limit=1")
	if p.NextCursor == "" {
		t.Fatal("expected cursor")
	}
	_, p2 := get("?limit=1&cursor=" + p.NextCursor)
	if keys(p2.Items) != "e2" {
		t.Fatalf("page 2: %s", keys(p2.Items))
	}
	// source error -> 500
	bad := newTL(&fakeSource{kind: KindEvent, err: errors.New("x")})
	rec := httptest.NewRecorder()
	m2 := http.NewServeMux()
	bad.Register(m2)
	m2.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/timeline", nil))
	if rec.Code != 500 {
		t.Fatalf("source error code %d", rec.Code)
	}
	// kinds endpoint
	resp, _ := http.Get(srv.URL + "/api/v1/timeline/kinds")
	var k struct {
		Kinds   []Kind `json:"kinds"`
		Default []Kind `json:"default"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&k)
	resp.Body.Close()
	if fmt.Sprint(k.Kinds) != "[console event]" || len(k.Default) != 3 {
		t.Fatalf("kinds %+v", k)
	}
}
