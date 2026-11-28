package logsearch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/replay/cslseek/csltest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const (
	adapterA = "01JADAPTERAAAAAAAAAAAAAAAA"
	adapterB = "01JADAPTERBBBBBBBBBBBBBBBB"
	sessA    = "01JSESSIONAAAAAAAAAAAAAAAA"
	sessB    = "01JSESSIONBBBBBBBBBBBBBBBB"
	sessSSH  = "01JSESSIONSSHSSHSSHSSHSSHS"
)

func sec(n int) time.Duration { return time.Duration(n) * time.Second }

// fixture writes three sessions:
//
//	A (adapter A, day 1): boot log with errors, IPs and a TX command, lines
//	   split across records and coloured with ANSI.
//	B (adapter B, day 2): a few lines.
//	SSH (ssh owner, day 2).
func fixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	csltest.Write(t, dir, adapterA, sessA, 2*time.Second,
		csltest.RX(sec(0), "U-Boot 2026.01\r\n"),
		csltest.RX(sec(1), "\x1b[1;31mERR"),
		csltest.RX(sec(2), "OR\x1b[0m: link down on port1\r\n"),
		csltest.RX(sec(3), "ip 192.0.2.10 assigned\r\n"),
		csltest.TX(sec(4), contracts.SourceWeb, "show error log\r"),
		csltest.RX(sec(5), "line five\r\nline six error\r\nline seven\r\n"),
		csltest.Event(sec(6), contracts.EvGap, "gap"),
		csltest.RX(sec(7), "kernel panic\r\n"),
		csltest.RX(sec(8), "tail without newline error"),
	)
	day2 := 24 * time.Hour
	csltest.Write(t, dir, adapterB, sessB, 0,
		csltest.RX(day2+sec(0), "login: admin\r\n"),
		csltest.RX(day2+sec(1), "error: bad password\r\n"),
		csltest.RX(day2+sec(2), "mac 00:00:5e:00:53:01\r\n"),
	)
	csltest.Write(t, dir, "ssh-profile1", sessSSH, 0,
		csltest.RX(day2+sec(3), "Traceback (most recent call last)\r\n"),
	)
	return dir
}

func lines(hits []Hit) []string {
	var out []string
	for _, h := range hits {
		out = append(out, h.Line)
	}
	return out
}

func TestSearchBasic(t *testing.T) {
	dir := fixture(t)
	s := &Searcher{Dir: dir}
	ctx := context.Background()
	res, err := s.Search(ctx, Query{Query: "error", CaseInsensitive: true})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ERROR: link down on port1", "line six error", "tail without newline error", "error: bad password"}
	if fmt.Sprint(lines(res.Hits)) != fmt.Sprint(want) {
		t.Fatalf("hits = %q", lines(res.Hits))
	}
	h := res.Hits[0]
	if h.SessionID != sessA || h.OwnerKey != adapterA || h.AdapterID != adapterA || h.Dir != contracts.DirRX {
		t.Fatalf("hit meta = %+v", h)
	}
	if !h.TS.Equal(csltest.Base.Add(sec(1))) {
		t.Fatalf("hit ts = %v (want line start)", h.TS)
	}
	if fmt.Sprint(h.Spans) != "[[0 5]]" {
		t.Fatalf("spans = %v", h.Spans)
	}
	if res.Truncated || res.NextCursor != "" || res.Stats.SessionsScanned != 3 || res.Stats.LinesScanned == 0 || res.Stats.BytesScanned == 0 {
		t.Fatalf("result = %+v", res)
	}
	// Case-sensitive plain.
	res, _ = s.Search(ctx, Query{Query: "ERROR"})
	if len(res.Hits) != 1 {
		t.Fatalf("case-sensitive = %q", lines(res.Hits))
	}
	// Regex with presets.
	res, _ = s.Search(ctx, Query{Query: `^kernel`, Regex: true, Presets: []string{"ipv4", "mac"}})
	if fmt.Sprint(lines(res.Hits)) != "[ip 192.0.2.10 assigned kernel panic mac 00:00:5e:00:53:01]" {
		t.Fatalf("regex+presets = %q", lines(res.Hits))
	}
}

func TestSearchTX(t *testing.T) {
	s := &Searcher{Dir: fixture(t)}
	res, _ := s.Search(context.Background(), Query{Query: "show", IncludeTX: true})
	if len(res.Hits) != 1 || res.Hits[0].Dir != contracts.DirTX || res.Hits[0].Line != "show error log" {
		t.Fatalf("tx hits = %+v", res.Hits)
	}
	res, _ = s.Search(context.Background(), Query{Query: "show"})
	if len(res.Hits) != 0 {
		t.Fatalf("tx searched by default: %+v", res.Hits)
	}
}

func TestSearchScope(t *testing.T) {
	dir := fixture(t)
	s := &Searcher{Dir: dir}
	ctx := context.Background()
	q := func(sc Scope) []string {
		res, err := s.Search(ctx, Query{Query: "error", CaseInsensitive: true, Presets: []string{"error"}, Scope: sc})
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, h := range res.Hits {
			ids = append(ids, h.SessionID[len(h.SessionID)-3:])
		}
		return ids
	}
	if got := q(Scope{SessionIDs: []string{sessB}}); fmt.Sprint(got) != "[BBB]" {
		t.Fatalf("session scope = %v", got)
	}
	if got := q(Scope{OwnerKeys: []string{"ssh-profile1"}}); fmt.Sprint(got) != "[SHS]" {
		t.Fatalf("owner scope = %v", got)
	}
	if got := q(Scope{AdapterIDs: []string{adapterB}}); fmt.Sprint(got) != "[BBB]" {
		t.Fatalf("adapter scope = %v", got)
	}
	// Time range inside session A: seconds 5..7.
	got := q(Scope{Since: csltest.Base.Add(sec(5)), Until: csltest.Base.Add(sec(7))})
	if fmt.Sprint(got) != "[AAA AAA]" { // "line six error", "kernel panic"
		t.Fatalf("time scope = %v", got)
	}
	if _, err := s.Search(ctx, Query{Query: "x", Scope: Scope{DeviceIDs: []string{"d1"}}}); err == nil {
		t.Fatal("device filter without DeviceOf accepted")
	}
	s.Catalog = FSCatalog{Dir: dir, DeviceOf: func(_ context.Context, k string) string {
		if k == adapterA {
			return "dev-a"
		}
		return ""
	}}
	res, err := s.Search(ctx, Query{Query: "error", CaseInsensitive: true, Scope: Scope{DeviceIDs: []string{"dev-a"}}})
	if err != nil || len(res.Hits) != 3 || res.Hits[0].DeviceID != "dev-a" {
		t.Fatalf("device scope = %+v %v", res.Hits, err)
	}
}

func TestSearchContext(t *testing.T) {
	s := &Searcher{Dir: fixture(t)}
	res, err := s.Search(context.Background(), Query{Query: "line six", Context: 2, Scope: Scope{SessionIDs: []string{sessA}}})
	if err != nil || len(res.Hits) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	c := res.Hits[0].Context
	if fmt.Sprint(c.Before) != "[ip 192.0.2.10 assigned line five]" || fmt.Sprint(c.After) != "[line seven kernel panic]" {
		t.Fatalf("context = %+v", c)
	}
	// Hit at the end of the session has partial after-context.
	res, _ = s.Search(context.Background(), Query{Query: "tail", Context: 3, Scope: Scope{SessionIDs: []string{sessA}}})
	if len(res.Hits) != 1 || len(res.Hits[0].Context.After) != 0 || len(res.Hits[0].Context.Before) != 3 {
		t.Fatalf("tail context = %+v", res.Hits)
	}
}

func TestSearchValidation(t *testing.T) {
	s := &Searcher{Dir: t.TempDir()}
	ctx := context.Background()
	bad := []Query{
		{},
		{Query: "x", Context: -1},
		{Query: "x", Context: 11},
		{Query: "x", MaxResults: 1001},
		{Query: "x", MaxResults: -1},
		{Query: "x", Scope: Scope{Since: csltest.Base, Until: csltest.Base.Add(-time.Second)}},
		{Query: "x", Scope: Scope{LiveSessions: []string{"s"}}},
		{Query: "x", Scope: Scope{LiveSessions: make([]string, 33)}},
		{Query: "x", Cursor: "!!!"},
		{Query: "x", Cursor: encodeCursor(cursor{V: 1, Q: "other"})},
		{Query: "x", Cursor: encodeCursor(cursor{V: 2})},
	}
	for i, q := range bad {
		if _, err := s.Search(ctx, q); err == nil {
			t.Errorf("query %d accepted: %+v", i, q)
		}
	}
	// Empty logs dir: no hits, no error.
	res, err := s.Search(ctx, Query{Query: "x"})
	if err != nil || len(res.Hits) != 0 || res.Hits == nil {
		t.Fatalf("empty = %+v %v", res, err)
	}
}

// pageAll pages through q with the given page size and returns all hits.
func pageAll(t *testing.T, s *Searcher, q Query, page int) []Hit {
	t.Helper()
	q.MaxResults = page
	var all []Hit
	for i := 0; i < 1000; i++ {
		res, err := s.Search(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Hits) > page {
			t.Fatalf("page %d has %d hits", i, len(res.Hits))
		}
		all = append(all, res.Hits...)
		if res.NextCursor == "" {
			if res.Truncated && res.Reason != ReasonMaxResults {
				t.Fatalf("truncated without cursor: %+v", res)
			}
			return all
		}
		if res.Reason != ReasonMaxResults {
			t.Fatalf("cursor with reason %q", res.Reason)
		}
		q.Cursor = res.NextCursor
	}
	t.Fatal("paging did not terminate")
	return nil
}

func TestSearchPagination(t *testing.T) {
	dir := fixture(t)
	// A dense session: many matching lines sharing timestamps, multiple per record.
	var frames []string
	for i := 0; i < 60; i++ {
		frames = append(frames, fmt.Sprintf("hit %d a\r\nhit %d b\r\nmiss %d\r\n", i, i, i))
	}
	day3 := 48 * time.Hour
	var fr []contracts.Frame
	for i, f := range frames {
		fr = append(fr, csltest.RX(day3+time.Duration(i/3)*time.Second, f)) // 3 records per ts
		if i == 16 {
			fr = append(fr, csltest.TX(day3+sec(5), contracts.SourceMCP, "hit tx\r"))
		}
	}
	csltest.Write(t, dir, adapterA, "01JSESSIONDENSEDENSEDENSE0", time.Second, fr...)
	s := &Searcher{Dir: dir}
	for _, q := range []Query{
		{Query: "hit", IncludeTX: true},
		{Query: "error", CaseInsensitive: true, Context: 2},
		{Presets: []string{"error", "ipv4"}, Context: 1},
	} {
		full, err := s.Search(context.Background(), q)
		if err != nil || full.Truncated {
			t.Fatalf("full = %+v %v", full.Reason, err)
		}
		for _, page := range []int{1, 2, 7} {
			got := pageAll(t, s, q, page)
			if len(got) != len(full.Hits) {
				t.Fatalf("%q page %d: %d hits, want %d", q.Query, page, len(got), len(full.Hits))
			}
			for i := range got {
				if got[i].Line != full.Hits[i].Line || !got[i].TS.Equal(full.Hits[i].TS) || got[i].SessionID != full.Hits[i].SessionID {
					t.Fatalf("%q page %d hit %d = %q, want %q", q.Query, page, i, got[i].Line, full.Hits[i].Line)
				}
			}
		}
	}
}

func TestSearchLimits(t *testing.T) {
	dir := fixture(t)
	ctx := context.Background()
	// Scan limit.
	s := &Searcher{Dir: dir, Limits: Limits{MaxScanBytes: 20}}
	res, err := s.Search(ctx, Query{Query: "error", CaseInsensitive: true})
	if err != nil || res.Reason != ReasonScanLimit || res.NextCursor == "" {
		t.Fatalf("scan limit = %+v %v", res, err)
	}
	// Session limit.
	s = &Searcher{Dir: dir, Limits: Limits{MaxSessions: 1}}
	res, err = s.Search(ctx, Query{Query: "error", CaseInsensitive: true})
	if err != nil || res.Reason != ReasonSessionLimit || res.NextCursor == "" || len(res.Hits) != 3 {
		t.Fatalf("session limit = %+v %v", res, err)
	}
	q := Query{Query: "error", CaseInsensitive: true, Cursor: res.NextCursor}
	res, err = s.Search(ctx, q)
	if err != nil || len(res.Hits) != 1 || res.Hits[0].SessionID != sessB {
		t.Fatalf("after session limit = %+v %v", res, err)
	}
	// Deadline: an immediately expiring query.
	s = &Searcher{Dir: dir, Limits: Limits{DefaultTimeout: time.Nanosecond}}
	res, err = s.Search(ctx, Query{Query: "error"})
	if err != nil || res.Reason != ReasonDeadline || !res.Truncated {
		t.Fatalf("deadline = %+v %v", res, err)
	}
	// Timeout above the max is clamped (and works).
	s = &Searcher{Dir: dir, Limits: Limits{MaxTimeout: time.Nanosecond}}
	res, _ = s.Search(ctx, Query{Query: "error", Timeout: contracts.Duration(time.Hour)})
	if res.Reason != ReasonDeadline {
		t.Fatalf("clamped timeout = %+v", res)
	}
	// Canceled by the caller.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	res, err = (&Searcher{Dir: dir}).Search(cctx, Query{Query: "error"})
	if err != nil || res.Reason != ReasonCanceled {
		t.Fatalf("canceled = %+v %v", res, err)
	}
	// Long lines are cut in the hit.
	csltest.Write(t, dir, adapterA, "01JSESSIONLONGLONGLONGLONG", 0,
		csltest.RX(72*time.Hour, strings.Repeat("x", 50)+"needle"+strings.Repeat("y", 50)+"\n"))
	s = &Searcher{Dir: dir, Limits: Limits{MaxHitLine: 52}}
	res, _ = s.Search(ctx, Query{Query: "needle", Context: 1})
	if len(res.Hits) != 1 || !res.Hits[0].Truncated || len(res.Hits[0].Line) != 52 || fmt.Sprint(res.Hits[0].Spans) != "[[50 52]]" {
		t.Fatalf("cut = %+v", res.Hits)
	}
	s = &Searcher{Dir: dir, Limits: Limits{MaxHitLine: 10}}
	res, _ = s.Search(ctx, Query{Query: "needle"})
	if len(res.Hits) != 1 || len(res.Hits[0].Spans) != 0 {
		t.Fatalf("span beyond cut = %+v", res.Hits)
	}
}

type stubCatalog struct {
	s     []SessionInfo
	trunc bool
	err   error
}

func (c stubCatalog) Sessions(context.Context, Filter) ([]SessionInfo, bool, error) {
	return c.s, c.trunc, c.err
}

func TestSearchCatalogVariants(t *testing.T) {
	dir := fixture(t)
	ctx := context.Background()
	s := &Searcher{Dir: dir, Catalog: stubCatalog{err: errors.New("db down")}}
	if _, err := s.Search(ctx, Query{Query: "x"}); err == nil {
		t.Fatal("catalog error swallowed")
	}
	s.Catalog = stubCatalog{s: []SessionInfo{{SessionID: "gone", OwnerKey: adapterA}, {SessionID: sessB, OwnerKey: adapterB}}, trunc: true}
	res, err := s.Search(ctx, Query{Query: "error"})
	if err != nil || len(res.Hits) != 1 || res.Reason != ReasonSessionLimit {
		t.Fatalf("purged/truncated = %+v %v", res, err)
	}
	// Cursor whose session disappeared.
	qh := queryHash(Query{Query: "error"})
	if _, err := s.Search(ctx, Query{Query: "error", Cursor: encodeCursor(cursor{V: 1, Q: qh, SID: "zzz", Key: "k"})}); err == nil {
		t.Fatal("stale cursor accepted")
	}
	// Unreadable segment surfaces an error.
	segDir := filepath.Join(dir, adapterB, "2026-11-29")
	p := filepath.Join(segDir, sessB+".csl")
	os.Chmod(p, 0)
	defer os.Chmod(p, 0o644)
	if f, err := os.Open(p); err == nil {
		f.Close()
		t.Skip("running as root; cannot make file unreadable")
	}
	s.Catalog = nil
	if _, err := s.Search(ctx, Query{Query: "error"}); err == nil {
		t.Fatal("unreadable segment ignored")
	}
}

type fakeLive struct {
	frames map[string][]contracts.Frame
	err    error
}

func (f fakeLive) ReadLive(_ context.Context, id string, max int) ([]contracts.Frame, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.frames[id], nil
}

func TestSearchLive(t *testing.T) {
	dir := fixture(t)
	ctx := context.Background()
	live := fakeLive{frames: map[string][]contracts.Frame{
		"live1": {
			csltest.RX(sec(100), "live error one\r\nlive "),
			csltest.RX(sec(101), "error two\r\npartial error"),
		},
	}}
	s := &Searcher{Dir: dir, Live: live}
	res, err := s.Search(ctx, Query{Query: "error", Scope: Scope{LiveSessions: []string{"live1"}}})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(lines(res.Hits)) != "[live error one live error two partial error]" || !res.Hits[0].Live || res.Hits[0].SessionID != "live1" {
		t.Fatalf("live = %+v", res.Hits)
	}
	// Live + stored.
	res, _ = s.Search(ctx, Query{Query: "error", Scope: Scope{LiveSessions: []string{"live1"}, SessionIDs: []string{sessB}}})
	if len(res.Hits) != 4 || res.Hits[3].SessionID != sessB {
		t.Fatalf("live+stored = %+v", lines(res.Hits))
	}
	// Live fills the page: the cursor continues with stored logs.
	q := Query{Query: "error", MaxResults: 2, Scope: Scope{LiveSessions: []string{"live1"}, SessionIDs: []string{sessB}}}
	res, _ = s.Search(ctx, q)
	if len(res.Hits) != 2 || res.NextCursor == "" {
		t.Fatalf("live page = %+v", res)
	}
	q.Cursor = res.NextCursor
	res, _ = s.Search(ctx, q)
	if len(res.Hits) != 1 || res.Hits[0].SessionID != sessB {
		t.Fatalf("stored page = %+v", res.Hits)
	}
	// Live only, page filled: no cursor.
	res, _ = s.Search(ctx, Query{Query: "error", MaxResults: 1, Scope: Scope{LiveSessions: []string{"live1", "live1"}}})
	if len(res.Hits) != 1 || res.NextCursor != "" || res.Reason != ReasonMaxResults {
		t.Fatalf("live only = %+v", res)
	}
	s.Live = fakeLive{err: contracts.Errf(contracts.ErrNotFound, "no session")}
	if _, err := s.Search(ctx, Query{Query: "error", Scope: Scope{LiveSessions: []string{"x"}}}); err == nil {
		t.Fatal("live error swallowed")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if res, err := s.Search(cctx, Query{Query: "error", Scope: Scope{LiveSessions: []string{"x"}}}); err != nil || res.Reason != ReasonCanceled {
		t.Fatalf("live canceled = %+v %v", res, err)
	}
}

func TestAdapterIDOf(t *testing.T) {
	for k, want := range map[string]string{adapterA: adapterA, "ssh-p": "", "telnet-p": "", "shell-local": "", "adhoc-ssh-abc": ""} {
		if got := AdapterIDOf(k); got != want {
			t.Errorf("AdapterIDOf(%q) = %q", k, got)
		}
	}
}

func TestFSCatalogLimit(t *testing.T) {
	dir := fixture(t)
	got, trunc, err := FSCatalog{Dir: dir}.Sessions(context.Background(), Filter{Limit: 2})
	if err != nil || !trunc || len(got) != 2 {
		t.Fatalf("limit = %+v %v %v", got, trunc, err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := (FSCatalog{Dir: dir}).Sessions(cctx, Filter{}); err == nil {
		t.Fatal("canceled walk")
	}
}
