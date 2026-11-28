package logsapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/api/apitest"
	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/replay"
	"github.com/perrosenlind/consoleserver/internal/app/replay/cslseek/csltest"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const (
	adapterA = "01JADAPTER00000000000000A1"
	deviceA  = "01JDEVICE000000000000000D1"
	sessA    = "01JSESSION0000000000000001"
	sessB    = "01JSESSION0000000000000002"
)

func sec(n int) time.Duration { return time.Duration(n) * time.Second }

// fixture writes two stored sessions: sessA on adapterA (with a bookmark
// pair) and sessB on an SSH owner key.
func fixture(t *testing.T) (string, *api.MemAdapterRepo, *api.MemBookmarkRepo) {
	t.Helper()
	dir := t.TempDir()
	csltest.Write(t, dir, adapterA, sessA, time.Second,
		csltest.RX(sec(0), "U-Boot 2026.01\r\n"),
		csltest.RX(sec(1), "\x1b[1mERROR: link down on port1\x1b[0m\r\n"),
		csltest.RX(sec(2), "ip 192.0.2.10 assigned\r\n"),
		csltest.TX(sec(3), contracts.SourceWeb, "show ver\r"),
		csltest.RX(sec(4), "router# "),
		csltest.RX(sec(6), "bye\r\n"),
	)
	csltest.Write(t, dir, "ssh-profile1", sessB, 0,
		csltest.RX(sec(0), "fw01 $ uptime\r\n"),
		csltest.RX(sec(1), "error: none\r\n"),
	)
	ads := api.NewMemAdapterRepo(contracts.Adapter{ID: adapterA, Name: "CONSOLE-01", DeviceID: deviceA,
		Settings: contracts.SerialSettings{Baud: 9600, DataBits: 8, Parity: "none", StopBits: 1, Flow: "none"}})
	bms := api.NewMemBookmarkRepo()
	for _, b := range []contracts.Bookmark{
		{ID: "bm1", SessionID: sessA, TS: csltest.Base.Add(sec(1)), Comment: "first"},
		{ID: "bm2", SessionID: sessA, TS: csltest.Base.Add(sec(4)), Comment: "second"},
		{ID: "bm3", SessionID: sessB, TS: csltest.Base.Add(sec(1))},
	} {
		if err := bms.PutBookmark(context.Background(), b); err != nil {
			t.Fatal(err)
		}
	}
	return dir, ads, bms
}

func newService(t *testing.T, mod func(*Deps)) (*Service, *apitest.FakeBroker) {
	t.Helper()
	dir, ads, bms := fixture(t)
	fb := apitest.NewFakeBroker()
	d := Deps{Broker: fb, LogsDir: dir, Adapters: ads, Bookmarks: bms,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if mod != nil {
		mod(&d)
	}
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	return s, fb
}

// server mounts the service through api.New (same as the integrator), which
// also proves the patterns do not collide with the built-in API routes.
func server(t *testing.T, s *Service, fb contracts.Broker) *httptest.Server {
	t.Helper()
	a := api.New(api.Deps{Broker: fb, Logs: s.LogExporter(), Routes: []restx.Routes{s},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	srv := httptest.NewServer(a)
	t.Cleanup(srv.Close)
	return srv
}

func do(t *testing.T, srv *httptest.Server, method, path, body string) (int, []byte, http.Header) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, srv.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-CSD-Client-Id", "test-client")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, resp.Header
}

func decodeJSON[T any](t *testing.T, b []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("decode %s: %v", b, err)
	}
	return v
}

func errCode(t *testing.T, b []byte) contracts.ErrorCode {
	t.Helper()
	return decodeJSON[struct {
		Error contracts.Error `json:"error"`
	}](t, b).Error.Code
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Deps{LogsDir: "x"}); err == nil {
		t.Fatal("nil broker accepted")
	}
	if _, err := New(Deps{Broker: apitest.NewFakeBroker()}); err == nil {
		t.Fatal("empty logs dir accepted")
	}
	s, err := New(Deps{Broker: apitest.NewFakeBroker(), LogsDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if s.Searcher() == nil || s.Store() == nil || s.LogExporter() == nil {
		t.Fatal("accessors nil")
	}
	if s.Store().Bookmarks != nil || s.baud.Accepter != nil {
		t.Fatal("optional deps should stay unset")
	}
	if s.LogExporter().Fallback == nil {
		t.Fatal("FakeBroker implements LogExporter; fallback expected")
	}
}

func TestCanonicalSearchRoutes(t *testing.T) {
	s, fb := newService(t, nil)
	srv := server(t, s, fb)

	code, b, _ := do(t, srv, "POST", "/api/v1/search", `{"query":"link down","context":1}`)
	if code != 200 {
		t.Fatalf("search = %d %s", code, b)
	}
	res := decodeJSON[struct {
		Hits []struct {
			SessionID string `json:"session_id"`
			AdapterID string `json:"adapter_id"`
			DeviceID  string `json:"device_id"`
			Line      string `json:"line"`
		} `json:"hits"`
	}](t, b)
	if len(res.Hits) != 1 || res.Hits[0].SessionID != sessA || res.Hits[0].AdapterID != adapterA ||
		res.Hits[0].DeviceID != deviceA || res.Hits[0].Line != "ERROR: link down on port1" {
		t.Fatalf("hits = %+v", res.Hits)
	}

	// device filter works through the adapter repo
	code, b, _ = do(t, srv, "POST", "/api/v1/search", `{"query":"error","case_insensitive":true,"scope":{"device_ids":["`+deviceA+`"]}}`)
	if code != 200 || !strings.Contains(string(b), sessA) || strings.Contains(string(b), sessB) {
		t.Fatalf("device scope = %d %s", code, b)
	}

	code, b, _ = do(t, srv, "GET", "/api/v1/search/presets", "")
	if code != 200 || !strings.Contains(string(b), "ipv4") {
		t.Fatalf("presets = %d %s", code, b)
	}
}

func TestDeviceFilterWithoutAdapters(t *testing.T) {
	s, fb := newService(t, func(d *Deps) { d.Adapters = nil })
	srv := server(t, s, fb)
	code, b, _ := do(t, srv, "POST", "/api/v1/search", `{"query":"x","scope":{"device_ids":["d"]}}`)
	if code != 400 {
		t.Fatalf("device filter without adapters = %d %s", code, b)
	}
}

func TestWebSearchAlias(t *testing.T) {
	s, fb := newService(t, nil)
	srv := server(t, s, fb)

	// body as built by terminal-plus buildSearchRequest
	body := `{"query":"","regex":false,"case_insensitive":true,"preset":"ip",` +
		`"from":"2026-11-28T09:00:00Z","to":"2026-11-28T11:00:00Z","session_ids":["` + sessA + `"],"limit":10}`
	code, b, _ := do(t, srv, "POST", "/api/v1/logs/search", body)
	if code != 200 {
		t.Fatalf("alias = %d %s", code, b)
	}
	res := decodeJSON[webSearchResponse](t, b)
	if len(res.Results) != 1 || res.Results[0].Line != "ip 192.0.2.10 assigned" || res.Results[0].SessionID != sessA ||
		len(res.Results[0].Before) != 2 || len(res.Results[0].Spans) == 0 {
		t.Fatalf("results = %+v", res.Results)
	}

	// regex + adapter scope, limit 1 -> cursor
	code, b, _ = do(t, srv, "POST", "/api/v1/logs/search", `{"query":"^(U-Boot|ip|router)","regex":true,"case_insensitive":false,"adapter_ids":["`+adapterA+`"],"limit":1}`)
	if code != 200 {
		t.Fatalf("regex = %d %s", code, b)
	}
	res = decodeJSON[webSearchResponse](t, b)
	if len(res.Results) != 1 || res.Cursor == "" || !res.Truncated {
		t.Fatalf("paged = %+v", res)
	}
	code, b, _ = do(t, srv, "POST", "/api/v1/logs/search", `{"query":"^(U-Boot|ip|router)","regex":true,"case_insensitive":false,"adapter_ids":["`+adapterA+`"],"limit":1,"cursor":"`+res.Cursor+`"}`)
	if code != 200 || decodeJSON[webSearchResponse](t, b).Results[0].Line != "ip 192.0.2.10 assigned" {
		t.Fatalf("page 2 = %d %s", code, b)
	}

	// canonical fields are accepted on the alias too
	code, b, _ = do(t, srv, "POST", "/api/v1/logs/search", `{"scope":{"session_ids":["`+sessB+`"]},"presets":["error"],"context":0,"max_results":5}`)
	if code != 200 {
		t.Fatalf("canonical on alias = %d %s", code, b)
	}
	res = decodeJSON[webSearchResponse](t, b)
	if len(res.Results) != 1 || res.Results[0].SessionID != sessB || res.Results[0].Before != nil {
		t.Fatalf("canonical on alias = %+v", res.Results)
	}

	for _, bad := range []string{``, `{"nope":1}`, `{"query":"(","regex":true}`, `{"query":""}`} {
		if code, b, _ := do(t, srv, "POST", "/api/v1/logs/search", bad); code != 400 {
			t.Errorf("%q = %d %s", bad, code, b)
		}
	}
}

func TestToQueryPresetPassThrough(t *testing.T) {
	q := webSearchRequest{Preset: "mac", Limit: 3}.toQuery()
	if len(q.Presets) != 1 || q.Presets[0] != "mac" || q.MaxResults != 3 || q.Context != webDefaultCtx {
		t.Fatalf("query = %+v", q)
	}
}

func TestLiveSearch(t *testing.T) {
	s, fb := newService(t, nil)
	srv := server(t, s, fb)
	id := fb.AddSession(contracts.KindSerial, adapterA)
	for _, l := range []string{"boot\r\n", "panic: kernel oops\r\n", "login: "} {
		if err := fb.EmitRX(id, l); err != nil {
			t.Fatal(err)
		}
	}
	code, b, _ := do(t, srv, "POST", "/api/v1/search", `{"query":"panic","scope":{"live_sessions":["`+id+`"]}}`)
	if code != 200 || !strings.Contains(string(b), "panic: kernel oops") || !strings.Contains(string(b), `"live":true`) {
		t.Fatalf("live = %d %s", code, b)
	}
	if fb.Subscribers(id) != 0 {
		t.Fatal("live attachment leaked")
	}
}

func TestLiveSourceEdges(t *testing.T) {
	fb := apitest.NewFakeBroker()
	l := &liveSource{b: fb, timeout: 50 * time.Millisecond}
	ctx := context.Background()
	if _, err := l.ReadLive(ctx, "missing", 100); err == nil {
		t.Fatal("missing session accepted")
	}
	id := fb.AddSession(contracts.KindShell, "local")
	if fr, err := l.ReadLive(ctx, id, 100); err != nil || len(fr) != 0 {
		t.Fatalf("empty = %v %v", fr, err)
	}
	for i := range 10 {
		_ = fb.EmitRX(id, strings.Repeat(string(rune('a'+i)), 10))
	}
	fr, err := l.ReadLive(ctx, id, 25)
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	for _, f := range fr {
		got.Write(f.Data)
	}
	if got.String() != "iiiiiiiiiijjjjjjjjjj" {
		t.Fatalf("tail = %q", got.String())
	}
	// attach failure
	fb.Fail = func(m string) error {
		if m == "Attach" {
			return errors.New("boom")
		}
		return nil
	}
	if _, err := l.ReadLive(ctx, id, 100); err == nil {
		t.Fatal("attach error swallowed")
	}
	fb.Fail = nil
	// canceled context returns what was read
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := l.ReadLive(cctx, id, 100); err != nil {
		t.Fatalf("canceled = %v", err)
	}
	// closed session: frames channel closes
	_ = fb.CloseSession(ctx, id, contracts.Principal{})
	_, _ = l.ReadLive(ctx, id, 100)
}

func TestTailWindow(t *testing.T) {
	w := &tailWindow{max: 4, maxFrames: 3}
	for _, s := range []string{"aa", "bb", "c", "d", "e", "ffffff"} {
		w.add(contracts.Frame{Data: []byte(s)})
	}
	fr := w.frames()
	if len(fr) != 1 || string(fr[0].Data) != "ffffff" {
		t.Fatalf("oversized newest frame must be kept alone: %+v", fr)
	}
	w = &tailWindow{max: 100, maxFrames: 2}
	for _, s := range []string{"a", "b", "c"} {
		w.add(contracts.Frame{Data: []byte(s)})
	}
	if fr := w.frames(); len(fr) != 2 || string(fr[0].Data) != "b" {
		t.Fatalf("frame cap: %+v", fr)
	}
}

func TestReplayRoutes(t *testing.T) {
	s, fb := newService(t, nil)
	srv := server(t, s, fb)

	code, b, _ := do(t, srv, "GET", "/api/v1/replay/"+sessA+"/meta", "")
	if code != 200 {
		t.Fatalf("meta = %d %s", code, b)
	}
	md := decodeJSON[replay.Metadata](t, b)
	if md.OwnerKey != adapterA || md.DurationMS != 6000 || len(md.Bookmarks) != 2 || md.Bookmarks[1].OffsetMS != 4000 {
		t.Fatalf("meta = %+v", md)
	}
	code, b, _ = do(t, srv, "GET", "/api/v1/replay/"+sessA+"/frames?from_ms=1000", "")
	if code != 200 || !strings.Contains(string(b), `"eof":true`) {
		t.Fatalf("frames = %d %s", code, b)
	}
	code, b, h := do(t, srv, "GET", "/api/v1/replay/"+sessA+"/export?format=text&from_bookmark=bm2&to_bookmark=bm1", "")
	if code != 200 || h.Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(string(b), "ERROR: link down") ||
		strings.Contains(string(b), "U-Boot") || strings.Contains(string(b), "bye") {
		t.Fatalf("export = %d %q", code, b)
	}
	code, b, _ = do(t, srv, "GET", "/api/v1/replay/"+sessA, "")
	if code != 200 || !strings.HasPrefix(string(b), `{"version":2`) {
		t.Fatalf("cast = %d %s", code, b)
	}
	code, b, _ = do(t, srv, "GET", "/api/v1/replay/nope/meta", "")
	if code != 404 {
		t.Fatalf("unknown = %d %s", code, b)
	}
}

func TestWebReplayAliases(t *testing.T) {
	s, fb := newService(t, nil)
	srv := server(t, s, fb)

	code, b, _ := do(t, srv, "GET", "/api/v1/sessions/"+sessA+"/replay/meta?from=2026-11-28T10:00:00Z", "")
	if code != 200 {
		t.Fatalf("meta alias = %d %s", code, b)
	}
	type metaWire struct {
		Start      time.Time `json:"start"`
		DurationMS int64     `json:"duration_ms"`
		Size       int64     `json:"size"`
		SizeBytes  int64     `json:"size_bytes"`
		Bookmarks  []struct {
			ID  string    `json:"id"`
			TMS int64     `json:"t_ms"`
			TS  time.Time `json:"ts"`
		} `json:"bookmarks"`
	}
	md := decodeJSON[metaWire](t, b)
	if !md.Start.Equal(csltest.Base) || md.DurationMS != 6000 || md.Size == 0 || md.Size != md.SizeBytes ||
		len(md.Bookmarks) != 2 || md.Bookmarks[0].TMS != 1000 || md.Bookmarks[1].ID != "bm2" {
		t.Fatalf("meta alias = %+v", md)
	}

	// float from_ms (engine sends tail+1) is accepted
	code, b, _ = do(t, srv, "GET", "/api/v1/sessions/"+sessA+"/replay/frames?from_ms=1000.5&max_bytes=65536", "")
	if code != 200 {
		t.Fatalf("frames alias = %d %s", code, b)
	}
	fr := decodeJSON[webFramesResponse](t, b)
	if !fr.Done || len(fr.Frames) != 4 || fr.Frames[0].TMS != 1000 || fr.NextMS == nil || *fr.NextMS != 6001 {
		t.Fatalf("frames alias = %+v", fr)
	}
	data, _ := base64.StdEncoding.DecodeString(fr.Frames[1].DataB64)
	if string(data) != "ip 192.0.2.10 assigned\r\n" {
		t.Fatalf("data_b64 = %q", data)
	}

	// paging through the alias the way the web engine does: no loss, no dup
	var all []string
	from := "0"
	for range 20 {
		code, b, _ = do(t, srv, "GET", "/api/v1/sessions/"+sessA+"/replay/frames?from_ms="+from+"&max_bytes=1&tx=true", "")
		if code != 200 {
			t.Fatalf("page = %d %s", code, b)
		}
		p := decodeJSON[webFramesResponse](t, b)
		for _, f := range p.Frames {
			d, _ := base64.StdEncoding.DecodeString(f.DataB64)
			all = append(all, string(d))
		}
		if p.Done {
			break
		}
		from = jsonNum(*p.NextMS)
	}
	if len(all) != 6 || all[3] != "show ver\r" {
		t.Fatalf("paged frames = %q", all)
	}

	for _, q := range []string{"from_ms=-1", "from_ms=x", "max_bytes=99999999999", "tx=maybe", "events=2x", "to_ms=x"} {
		if code, b, _ := do(t, srv, "GET", "/api/v1/sessions/"+sessA+"/replay/frames?"+q, ""); code != 400 {
			t.Errorf("%s = %d %s", q, code, b)
		}
	}
	if code, _, _ := do(t, srv, "GET", "/api/v1/sessions/nope/replay/frames", ""); code != 404 {
		t.Errorf("unknown frames = %d", code)
	}
	if code, _, _ := do(t, srv, "GET", "/api/v1/sessions/nope/replay/meta", ""); code != 404 {
		t.Errorf("unknown meta = %d", code)
	}
}

func jsonNum(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestToWebFrames(t *testing.T) {
	mk := func(ts ...float64) []replay.Frame {
		out := make([]replay.Frame, 0, len(ts))
		for _, v := range ts {
			out = append(out, replay.Frame{TMS: v, Dir: contracts.DirRX, Data: []byte("x")})
		}
		return out
	}
	// cut at the last millisecond
	r := toWebFrames(replay.FramesPage{Frames: mk(1, 2.2, 5.1, 5.7), NextCursor: "c"}, false)
	if len(r.Frames) != 2 || *r.NextMS != 5 || r.Done || r.NextCursor != "" {
		t.Fatalf("cut = %+v", r)
	}
	// one millisecond fills the page: skip past it
	r = toWebFrames(replay.FramesPage{Frames: mk(7.1, 7.2), NextCursor: "c"}, false)
	if len(r.Frames) != 2 || *r.NextMS != 8 || r.NextCursor != "c" {
		t.Fatalf("single bucket = %+v", r)
	}
	// cursor mode keeps the page whole
	r = toWebFrames(replay.FramesPage{Frames: mk(1, 5.1, 5.7), NextCursor: "c"}, true)
	if len(r.Frames) != 3 || r.NextCursor != "c" {
		t.Fatalf("cursor mode = %+v", r)
	}
	// EOF and empty
	r = toWebFrames(replay.FramesPage{Frames: mk(1, 1.5), EOF: true}, false)
	if len(r.Frames) != 2 || !r.Done || *r.NextMS != 2 {
		t.Fatalf("eof = %+v", r)
	}
	r = toWebFrames(replay.FramesPage{EOF: true}, false)
	if r.NextMS != nil || !r.Done || r.Frames == nil {
		t.Fatalf("empty = %+v", r)
	}
}

func TestAuthorization(t *testing.T) {
	var seen []string
	deny := authz.Func(func(p contracts.Principal, action, resource string) error {
		seen = append(seen, action+" "+resource)
		if strings.HasPrefix(resource, "session:"+sessB) || action == "logs.search" || action == "serial.baud_detect" {
			return errors.New("nope")
		}
		return nil
	})
	s, fb := newService(t, func(d *Deps) { d.Authz = deny })
	srv := server(t, s, fb)
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/api/v1/search", `{"query":"x"}`},
		{"POST", "/api/v1/logs/search", `{"query":"x"}`},
		{"GET", "/api/v1/replay/" + sessB + "/meta", ""},
		{"GET", "/api/v1/sessions/" + sessB + "/replay/meta", ""},
		{"GET", "/api/v1/sessions/" + sessB + "/replay/frames", ""},
		{"POST", "/api/v1/adapters/" + adapterA + "/baud-detect", `{}`},
	} {
		code, b, _ := do(t, srv, c.method, c.path, c.body)
		if code != 403 || errCode(t, b) != contracts.ErrForbidden {
			t.Errorf("%s %s = %d %s", c.method, c.path, code, b)
		}
	}
	if code, _, _ := do(t, srv, "GET", "/api/v1/sessions/"+sessA+"/replay/meta", ""); code != 200 {
		t.Errorf("allowed session = %d", code)
	}
	want := map[string]bool{"logs.search logs": true, "replay.read session:" + sessB: true, "serial.baud_detect adapter:" + adapterA: true}
	for _, s := range seen {
		delete(want, s)
	}
	if len(want) != 0 {
		t.Fatalf("missing authz calls %v (seen %v)", want, seen)
	}
	// a *contracts.Error from the authorizer is passed through
	s2, _ := newService(t, func(d *Deps) {
		d.Authz = authz.Func(func(contracts.Principal, string, string) error {
			return contracts.Errf(contracts.ErrNotFound, "hidden")
		})
	})
	if err := s2.allow(contracts.Principal{}, "a", "b"); !isCode(err, contracts.ErrNotFound) {
		t.Fatalf("passthrough = %v", err)
	}
}

func isCode(err error, c contracts.ErrorCode) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) && ce.Code == c
}

func TestClientKey(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.7:1234"
	if k := clientKey(r); k != "addr:192.0.2.7" {
		t.Fatal(k)
	}
	r.RemoteAddr = "pipe"
	if k := clientKey(r); k != "addr:pipe" {
		t.Fatal(k)
	}
	r.Header.Set("X-CSD-Client-Id", "c-1")
	if k := clientKey(r); k != "id:c-1" {
		t.Fatal(k)
	}
}
