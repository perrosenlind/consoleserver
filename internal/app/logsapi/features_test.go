package logsapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/api/apitest"
	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/logsearch"
	"github.com/perrosenlind/consoleserver/internal/app/mcp"
	"github.com/perrosenlind/consoleserver/internal/app/replay"
	"github.com/perrosenlind/consoleserver/internal/app/replay/cslseek/csltest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ---- LogExporter -----------------------------------------------------------

func readAll(t *testing.T, rc io.ReadCloser) string {
	t.Helper()
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestExporterFormats(t *testing.T) {
	s, fb := newService(t, nil)
	e := s.LogExporter()
	ctx := context.Background()
	for _, c := range []struct {
		format, ctype, want string
	}{
		{"text", "text/plain; charset=utf-8", "ERROR: link down on port1\r\n"},
		{"raw", "application/octet-stream", "\x1b[1mERROR"},
		{"csl", "application/vnd.csd.csl", ""},
		{"asciicast", "application/x-asciicast", `{"version":2`},
	} {
		body, ctype, err := e.ExportLog(ctx, sessA, time.Time{}, time.Time{}, c.format)
		if err != nil {
			t.Fatalf("%s: %v", c.format, err)
		}
		got := readAll(t, body)
		if ctype != c.ctype || !strings.Contains(got, c.want) || got == "" {
			t.Errorf("%s: %s %q", c.format, ctype, got)
		}
	}
	if strings.Contains(strings.Join(fb.Calls(), ","), "ExportLog") {
		t.Fatal("stored session must not hit the broker")
	}

	// empty range: 200-style empty body, no error
	from := csltest.Base.Add(time.Hour)
	body, _, err := e.ExportLog(ctx, sessA, from, from.Add(time.Minute), "raw")
	if err != nil || readAll(t, body) != "" {
		t.Fatalf("empty range = %v", err)
	}

	if _, _, err := e.ExportLog(ctx, sessA, time.Time{}, time.Time{}, "pdf"); !isCode(err, contracts.ErrInvalid) {
		t.Fatalf("bad format = %v", err)
	}
	if _, _, err := e.ExportLog(ctx, sessA, from, csltest.Base, "text"); !isCode(err, contracts.ErrInvalid) {
		t.Fatalf("reversed range = %v", err)
	}
}

func TestExporterFallback(t *testing.T) {
	s, fb := newService(t, nil)
	e := s.LogExporter()
	ctx := context.Background()
	live := fb.AddSession(contracts.KindShell, "local")
	_ = fb.EmitRX(live, "unflushed")
	body, ctype, err := e.ExportLog(ctx, live, time.Time{}, time.Time{}, "text")
	if err != nil || ctype != "text/plain; charset=utf-8" {
		t.Fatalf("fallback = %v %s", err, ctype)
	}
	if got := readAll(t, body); got != "unflushed" {
		t.Fatalf("fallback body = %q", got)
	}
	// asciicast never falls back
	if _, _, err := e.ExportLog(ctx, live, time.Time{}, time.Time{}, "asciicast"); !isCode(err, contracts.ErrNotFound) {
		t.Fatalf("asciicast fallback = %v", err)
	}
	// no fallback configured
	e2 := &Exporter{Store: e.Store}
	if _, _, err := e2.ExportLog(ctx, live, time.Time{}, time.Time{}, "text"); !isCode(err, contracts.ErrNotFound) {
		t.Fatalf("no fallback = %v", err)
	}
	if !fallbackable(contracts.Errf(contracts.ErrUnavailable, "x")) || fallbackable(errors.New("x")) ||
		fallbackable(contracts.Errf(contracts.ErrInvalid, "x")) {
		t.Fatal("fallbackable")
	}
}

func TestExporterCloseStopsExport(t *testing.T) {
	dir := t.TempDir()
	var frames []contracts.Frame
	for i := range 2000 {
		frames = append(frames, csltest.RX(time.Duration(i)*time.Millisecond, strings.Repeat("x", 512)+"\r\n"))
	}
	csltest.Write(t, dir, adapterA, sessA, time.Second, frames...)
	e := &Exporter{Store: &replay.Store{Dir: dir}}
	body, _, err := e.ExportLog(context.Background(), sessA, time.Time{}, time.Time{}, "raw")
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 100)
	if _, err := io.ReadFull(body, buf); err != nil {
		t.Fatal(err)
	}
	if err := body.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := body.Read(buf); err == nil {
		t.Fatal("read after close")
	}
}

func TestExporterResolveRange(t *testing.T) {
	s, _ := newService(t, nil)
	e := s.LogExporter()
	ctx := context.Background()
	from, to, err := e.ResolveRange(ctx, sessA, time.Time{}, time.Time{}, "bm2", "bm1")
	if err != nil || !from.Equal(csltest.Base.Add(sec(1))) || !to.Equal(csltest.Base.Add(sec(4))) {
		t.Fatalf("range = %v %v %v", from, to, err)
	}
	if _, _, err := e.ResolveRange(ctx, sessA, time.Time{}, time.Time{}, "bm3", ""); !isCode(err, contracts.ErrNotFound) {
		t.Fatalf("foreign bookmark = %v", err)
	}
	if _, _, err := e.ResolveRange(ctx, sessA, csltest.Base, time.Time{}, "bm1", ""); !isCode(err, contracts.ErrInvalid) {
		t.Fatalf("exclusive = %v", err)
	}
	s2, _ := newService(t, func(d *Deps) { d.Bookmarks = nil })
	if _, _, err := s2.LogExporter().ResolveRange(ctx, sessA, time.Time{}, time.Time{}, "bm1", ""); !isCode(err, contracts.ErrUnavailable) {
		t.Fatalf("no bookmarks = %v", err)
	}
}

func TestDownloadLogThroughAPI(t *testing.T) {
	s, fb := newService(t, nil)
	srv := server(t, s, fb)
	code, b, h := do(t, srv, "GET", "/api/v1/sessions/"+sessA+"/log?format=text", "")
	if code != 200 || h.Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(string(b), "ERROR: link down") {
		t.Fatalf("download = %d %s", code, b)
	}
	code, b, _ = do(t, srv, "GET", "/api/v1/sessions/nope/log?format=raw", "")
	if code != 404 {
		t.Fatalf("unknown = %d %s", code, b)
	}
}

// ---- adapters --------------------------------------------------------------

type pagedBookmarks struct {
	n     int
	calls int
	err   error
}

func (p *pagedBookmarks) ListBookmarks(_ context.Context, sid string, q api.ListQuery) ([]contracts.Bookmark, error) {
	p.calls++
	if p.err != nil {
		return nil, p.err
	}
	var out []contracts.Bookmark
	for i := range p.n {
		id := fmt.Sprintf("bm%06d", i)
		if id > q.After && len(out) < q.Limit {
			out = append(out, contracts.Bookmark{ID: id, SessionID: sid})
		}
	}
	return out, nil
}

func (p *pagedBookmarks) PutBookmark(context.Context, contracts.Bookmark) error { return nil }

func TestBookmarkLister(t *testing.T) {
	p := &pagedBookmarks{n: 2500}
	got, err := bookmarkLister{repo: p}.ListBookmarks(context.Background(), "s")
	if err != nil || len(got) != 2500 || p.calls != 3 {
		t.Fatalf("paged = %d %d %v", len(got), p.calls, err)
	}
	p = &pagedBookmarks{n: 50000}
	got, _ = bookmarkLister{repo: p}.ListBookmarks(context.Background(), "s")
	if len(got) != bookmarkPage*bookmarkPages || p.calls != bookmarkPages {
		t.Fatalf("bounded = %d %d", len(got), p.calls)
	}
	if _, err := (bookmarkLister{repo: &pagedBookmarks{err: errors.New("db")}}).ListBookmarks(context.Background(), "s"); err == nil {
		t.Fatal("error swallowed")
	}
}

type countingAdapters struct {
	*api.MemAdapterRepo
	mu    sync.Mutex
	gets  int
	fail  bool
	patch *api.AdapterPatch
}

func (c *countingAdapters) GetAdapter(ctx context.Context, id string) (contracts.Adapter, error) {
	c.mu.Lock()
	c.gets++
	c.mu.Unlock()
	if c.fail {
		return contracts.Adapter{}, contracts.Errf(contracts.ErrUnavailable, "db down")
	}
	return c.MemAdapterRepo.GetAdapter(ctx, id)
}

func (c *countingAdapters) UpdateAdapter(ctx context.Context, id string, p api.AdapterPatch) (contracts.Adapter, error) {
	c.mu.Lock()
	c.patch = &p
	c.mu.Unlock()
	return c.MemAdapterRepo.UpdateAdapter(ctx, id, p)
}

func TestCatalogDeviceMemo(t *testing.T) {
	dir := t.TempDir()
	for i := range 3 {
		csltest.Write(t, dir, adapterA, fmt.Sprintf("01JSESSION00000000000000%02d", i), 0, csltest.RX(sec(i), "x\r\n"))
	}
	csltest.Write(t, dir, "ssh-p", sessB, 0, csltest.RX(0, "y\r\n"))
	ads := &countingAdapters{MemAdapterRepo: api.NewMemAdapterRepo(contracts.Adapter{ID: adapterA, DeviceID: deviceA})}
	c := &catalog{dir: dir, adapters: ads}
	got, _, err := c.Sessions(context.Background(), logsearch.Filter{DeviceIDs: []string{deviceA}})
	if err != nil || len(got) != 3 || got[0].DeviceID != deviceA {
		t.Fatalf("sessions = %+v %v", got, err)
	}
	if ads.gets != 1 {
		t.Fatalf("GetAdapter calls = %d, want 1 (memoized)", ads.gets)
	}
	ads.fail = true
	got, _, _ = c.Sessions(context.Background(), logsearch.Filter{})
	if len(got) != 4 || got[0].DeviceID != "" {
		t.Fatalf("lookup failure should leave device empty: %+v", got)
	}
}

// statefulBroker hides FakeBroker.PortState or reports fixed settings.
type statefulBroker struct {
	*apitest.FakeBroker
	st  contracts.SerialSettings
	err error
}

func (b statefulBroker) PortState(context.Context, string) (contracts.SerialSettings, contracts.ModemLines, error) {
	return b.st, contracts.ModemLines{}, b.err
}

type plainBroker struct{ contracts.Broker }

func TestResolveAdapter(t *testing.T) {
	ctx := context.Background()
	s, fb := newService(t, nil)
	if _, _, err := s.resolveAdapter(ctx, adapterA); !isCode(err, contracts.ErrNotFound) {
		t.Fatalf("no session = %v", err)
	}
	if _, _, err := s.resolveAdapter(ctx, "unknown"); !isCode(err, contracts.ErrNotFound) {
		t.Fatalf("unknown adapter = %v", err)
	}
	closed := fb.AddSession(contracts.KindSerial, adapterA)
	_ = fb.CloseSession(ctx, closed, contracts.Principal{})
	_ = fb.AddSession(contracts.KindShell, adapterA)
	sid := fb.AddSession(contracts.KindSerial, adapterA)
	got, st, err := s.resolveAdapter(ctx, adapterA)
	if err != nil || got != sid || st.Baud != 9600 {
		t.Fatalf("resolve = %s %+v %v", got, st, err)
	}
	// port state wins over the adapter record
	s.d.Broker = statefulBroker{FakeBroker: fb, st: contracts.SerialSettings{Baud: 115200}}
	if _, st, _ := s.resolveAdapter(ctx, adapterA); st.Baud != 115200 {
		t.Fatalf("port state = %+v", st)
	}
	// no adapters, no port state: unknown settings
	s.d.Adapters = nil
	s.d.Broker = plainBroker{fb}
	if _, _, err := s.resolveAdapter(ctx, adapterA); !isCode(err, contracts.ErrUnavailable) {
		t.Fatalf("unknown settings = %v", err)
	}
	fb.Fail = func(m string) error {
		if m == "ListSessions" {
			return errors.New("broker down")
		}
		return nil
	}
	if _, _, err := s.resolveAdapter(ctx, adapterA); err == nil {
		t.Fatal("list error swallowed")
	}
}

func TestSettingsAccepter(t *testing.T) {
	ads := &countingAdapters{MemAdapterRepo: api.NewMemAdapterRepo(contracts.Adapter{ID: adapterA})}
	a := settingsAccepter{u: ads, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := a.Accept(context.Background(), adapterA, contracts.SerialSettings{Baud: 19200}, contracts.Principal{}); err != nil {
		t.Fatal(err)
	}
	if ads.patch == nil || ads.patch.Settings.Baud != 19200 {
		t.Fatalf("patch = %+v", ads.patch)
	}
	if err := a.Accept(context.Background(), "missing", contracts.SerialSettings{}, contracts.Principal{}); err == nil {
		t.Fatal("missing adapter accepted")
	}
}

// ---- baud detect -----------------------------------------------------------

func TestBaudDetectRoute(t *testing.T) {
	ads := &countingAdapters{MemAdapterRepo: api.NewMemAdapterRepo(contracts.Adapter{ID: adapterA,
		Settings: contracts.SerialSettings{Baud: 9600, DataBits: 8, Parity: "none", StopBits: 1, Flow: "none"}})}
	s, fb := newService(t, func(d *Deps) { d.Adapters = ads; d.BaudLockTTL = 300 * time.Millisecond })
	srv := server(t, s, fb)

	code, b, _ := do(t, srv, "POST", "/api/v1/adapters/"+adapterA+"/baud-detect", `{"candidates":[115200],"dwell":"200ms"}`)
	if code != 404 {
		t.Fatalf("no session = %d %s", code, b)
	}
	sid := fb.AddSession(contracts.KindSerial, adapterA)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tk := time.NewTicker(20 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tk.C:
				_ = fb.EmitRX(sid, "FortiGate login: admin\r\nWelcome to the device console\r\n")
			}
		}
	}()
	code, b, _ = do(t, srv, "POST", "/api/v1/adapters/"+adapterA+"/baud-detect", `{"candidates":[115200],"dwell":"300ms","accept":true,"margin":0.01}`)
	close(stop)
	wg.Wait()
	if code != 200 {
		t.Fatalf("detect = %d %s", code, b)
	}
	var res struct {
		Recommended *contracts.SerialSettings `json:"recommended"`
		Accepted    bool                      `json:"accepted"`
		Applied     bool                      `json:"applied"`
	}
	if err := json.Unmarshal(b, &res); err != nil {
		t.Fatal(err)
	}
	if res.Recommended == nil || res.Recommended.Baud != 115200 || !res.Accepted || !res.Applied {
		t.Fatalf("result = %s", b)
	}
	if ads.patch == nil || ads.patch.Settings.Baud != 115200 {
		t.Fatalf("accepted settings not stored: %+v", ads.patch)
	}
	calls := strings.Join(fb.Calls(), ",")
	if !strings.Contains(calls, "AcquireConfigLock") || !strings.Contains(calls, "ReleaseConfigLock") {
		t.Fatalf("lock not used: %s", calls)
	}
	if code, b, _ := do(t, srv, "POST", "/api/v1/adapters/"+adapterA+"/baud-detect", `{"bogus":1}`); code != 400 {
		t.Fatalf("bad body = %d %s", code, b)
	}
}

// ---- MCP -------------------------------------------------------------------

func tool(t *testing.T, s *Service, name string) mcp.Tool {
	t.Helper()
	for _, tl := range s.MCPTools().Tools() {
		if tl.Name == name {
			if !json.Valid(tl.InputSchema) {
				t.Fatalf("%s schema invalid", name)
			}
			return tl
		}
	}
	t.Fatalf("tool %s missing", name)
	return mcp.Tool{}
}

func call(t *testing.T, tl mcp.Tool, args string) (*mcp.Result, error) {
	t.Helper()
	return tl.Handler(context.Background(), mcp.Call{Principal: contracts.Principal{Name: "agent", Source: contracts.SourceMCP, ClientID: "m1"},
		Args: json.RawMessage(args)})
}

func TestMCPSearchLogs(t *testing.T) {
	s, _ := newService(t, nil)
	tl := tool(t, s, "search_logs")
	res, err := call(t, tl, `{"query":"LINK DOWN","adapter_id":"`+adapterA+`","since":"2026-11-28T09:00:00Z","until":"2026-11-28T11:00:00Z","context_lines":1}`)
	if err != nil || res.IsError {
		t.Fatalf("search = %v %+v", err, res)
	}
	out := res.StructuredContent.(mcpSearchResult)
	if len(out.Hits) != 1 || out.Hits[0].DeviceID != deviceA || out.Hits[0].Context == nil || len(out.Hits[0].Context.Before) != 1 ||
		!strings.Contains(res.Content[0].Text, "ERROR: link down on port1") {
		t.Fatalf("hits = %+v %q", out, res.Content[0].Text)
	}
	// case sensitive opt-out, session + device scope, presets, paging
	res, err = call(t, tl, `{"query":"LINK DOWN","case_insensitive":false}`)
	if err != nil || len(res.StructuredContent.(mcpSearchResult).Hits) != 0 {
		t.Fatalf("case sensitive = %v %+v", err, res)
	}
	res, err = call(t, tl, `{"presets":["error"],"session_id":"`+sessA+`","device_id":"`+deviceA+`","max_results":1}`)
	if err != nil {
		t.Fatal(err)
	}
	if o := res.StructuredContent.(mcpSearchResult); len(o.Hits) != 1 || o.Hits[0].SessionID != sessA {
		t.Fatalf("preset page = %+v", o)
	}
	for _, bad := range []string{`{}`, `{"query":"x","max_results":500}`, `{"query":"x","context_lines":11}`,
		`{"query":"(","regex":true}`, `{"query":"x","nope":1}`, `{"query":"` + strings.Repeat("a", 1025) + `"}`} {
		if _, err := call(t, tl, bad); !mcp.IsInvalidParams(err) {
			t.Errorf("%.40s = %v", bad, err)
		}
	}
}

func TestMCPSearchTruncatedText(t *testing.T) {
	s, _ := newService(t, nil)
	res, err := call(t, tool(t, s, "search_logs"), `{"query":"e","max_results":1}`)
	if err != nil || !strings.Contains(res.Content[0].Text, "truncated") {
		t.Fatalf("truncated = %v %+v", err, res)
	}
}

func TestMCPSearchSharesLimiter(t *testing.T) {
	s, _ := newService(t, nil)
	rel, err := s.Searcher().Limiter.Acquire("mcp:m1")
	if err != nil {
		t.Fatal(err)
	}
	defer rel()
	_, err = call(t, tool(t, s, "search_logs"), `{"query":"x"}`)
	if !isCode(err, contracts.ErrResourceLimit) {
		t.Fatalf("busy client = %v", err)
	}
	if k := mcpClientKey(contracts.Principal{Name: "n"}); k != "mcp:n" {
		t.Fatal(k)
	}
}

func TestMCPReplayMeta(t *testing.T) {
	s, _ := newService(t, nil)
	tl := tool(t, s, "replay_meta")
	res, err := call(t, tl, `{"session_id":"`+sessA+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	if md := res.StructuredContent.(replay.Metadata); md.DurationMS != 6000 || len(md.Bookmarks) != 2 {
		t.Fatalf("meta = %+v", md)
	}
	if _, err := call(t, tl, `{}`); !mcp.IsInvalidParams(err) {
		t.Fatalf("missing id = %v", err)
	}
	if _, err := call(t, tl, `{"session_id":1}`); !mcp.IsInvalidParams(err) {
		t.Fatalf("bad args = %v", err)
	}
	if _, err := call(t, tl, `{"session_id":"nope"}`); !isCode(err, contracts.ErrNotFound) {
		t.Fatalf("unknown = %v", err)
	}
}

func TestMCPAuthz(t *testing.T) {
	s, _ := newService(t, func(d *Deps) {
		d.Authz = authz.Func(func(p contracts.Principal, action, resource string) error {
			if p.Source != contracts.SourceMCP {
				t.Errorf("principal = %+v", p)
			}
			return errors.New("denied")
		})
	})
	if _, err := call(t, tool(t, s, "search_logs"), `{"query":"x"}`); !isCode(err, contracts.ErrForbidden) {
		t.Fatalf("search = %v", err)
	}
	if _, err := call(t, tool(t, s, "replay_meta"), `{"session_id":"x"}`); !isCode(err, contracts.ErrForbidden) {
		t.Fatalf("meta = %v", err)
	}
}

func TestMCPRegisterWithCore(t *testing.T) {
	s, fb := newService(t, nil)
	srv := mcp.NewServer(mcp.Options{})
	if err := srv.Register(mcp.Core(mcp.CoreDeps{Broker: fb, Adapters: api.NewMemAdapterRepo(),
		Devices: api.NewMemDeviceRepo(), Bookmarks: api.NewMemBookmarkRepo()})); err != nil {
		t.Fatal(err)
	}
	if err := srv.Register(s.MCPTools()); err != nil {
		t.Fatalf("register: %v", err)
	}
}

func TestToolError(t *testing.T) {
	if !mcp.IsInvalidParams(toolError(contracts.Errf(contracts.ErrInvalid, "bad"))) {
		t.Fatal("invalid not mapped")
	}
	e := errors.New("x")
	if toolError(e) != e {
		t.Fatal("other errors pass through")
	}
}
