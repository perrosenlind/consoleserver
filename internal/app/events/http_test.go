package events

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func newServer(t *testing.T, s EventStore, hb time.Duration) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	(&API{Store: s, Heartbeat: hb}).Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func getJSON(t *testing.T, url string, v any) int {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if v != nil {
		_ = json.NewDecoder(resp.Body).Decode(v)
	}
	return resp.StatusCode
}

func TestHTTPListGetCreate(t *testing.T) {
	s, evs := seed(t)
	srv := newServer(t, s, 0)

	var page contracts.Page[contracts.Event]
	cases := []struct {
		q    string
		code int
		want string
	}{
		{"", 200, "[1 2 3 4 5 6 7 8 9 10]"},
		{"?category=trigger&min_severity=error", 200, "[9]"},
		{"?type=health.*&limit=2", 200, "[2 4]"},
		{"?order=desc&limit=2", 200, "[10 9]"},
		{"?since=" + evs[7].ID, 200, "[9 10]"},
		{"?session_id=s1&q=msg", 200, "[2 5 8]"},
		{"?source=TRIGGER", 200, "[]"},
		{"?from=2026-01-01T00:03:00Z&to=2026-01-01T00:05:00Z", 200, "[4 5]"},
		{"?min_severity=bogus", 400, ""},
		{"?from=bad", 400, ""},
		{"?to=bad", 400, ""},
		{"?limit=0", 400, ""},
		{"?since=bad", 400, ""},
	}
	for _, c := range cases {
		page = contracts.Page[contracts.Event]{}
		code := getJSON(t, srv.URL+"/api/v1/events"+c.q, &page)
		if code != c.code {
			t.Errorf("%s: code %d", c.q, code)
			continue
		}
		if c.code == 200 && ids(page.Items) != c.want {
			t.Errorf("%s: got %s want %s", c.q, ids(page.Items), c.want)
		}
	}

	var ev contracts.Event
	if code := getJSON(t, srv.URL+"/api/v1/events/"+evs[3].ID, &ev); code != 200 || ev.ID != evs[3].ID {
		t.Fatalf("get: %d %+v", code, ev)
	}
	if code := getJSON(t, srv.URL+"/api/v1/events/ev_ffffffffffffffff", nil); code != 404 {
		t.Fatalf("missing: %d", code)
	}

	body := `{"type":"note","message":"HA failover observed here","severity":"notice","session_id":"s9","data":{"k":1}}`
	req, _ := http.NewRequest("POST", srv.URL+"/api/v1/events", strings.NewReader(body))
	req.Header.Set("X-CSD-Client", "web")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var created contracts.Event
	_ = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	if resp.StatusCode != 201 || created.Category != "user" || created.Source != contracts.SourceWeb || created.SessionID != "s9" {
		t.Fatalf("create: %d %+v", resp.StatusCode, created)
	}
	for _, bad := range []string{`{"type":""}`, `{"type":"x","severity":"loud"}`, `{"nope":1}`} {
		resp, _ := http.Post(srv.URL+"/api/v1/events", "application/json", strings.NewReader(bad))
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Errorf("%s: %d", bad, resp.StatusCode)
		}
	}
}

func TestRegisterHelper(t *testing.T) {
	mux := http.NewServeMux()
	Register(mux, NewMemStore(Options{}))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/events", nil))
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
}

// sseReader reads SSE frames from a response.
type sseReader struct{ r *bufio.Reader }

// next returns the next non-empty block (lines until a blank line).
func (s *sseReader) next(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	for {
		line, err := s.r.ReadString('\n')
		if err != nil {
			t.Fatalf("read: %v (so far %q)", err, b.String())
		}
		if line == "\n" {
			if b.Len() > 0 {
				return b.String()
			}
			continue
		}
		b.WriteString(line)
	}
}

func openStream(t *testing.T, ctx context.Context, url string, hdr map[string]string) (*http.Response, *sseReader) {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp, &sseReader{r: bufio.NewReader(resp.Body)}
}

func TestSSEReplayLiveHeartbeat(t *testing.T) {
	s := NewMemStore(Options{})
	var evs []contracts.Event
	for i := 0; i < 3; i++ {
		evs = append(evs, mustPublish(t, s, contracts.Event{Type: "boot", Category: "health"}))
	}
	mustPublish(t, s, contracts.Event{Type: "other", Category: "audit"})
	srv := newServer(t, s, 30*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	resp, rd := openStream(t, ctx, srv.URL+"/api/v1/events/stream?category=health&since="+evs[0].ID, nil)
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("status %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	for _, want := range []string{evs[1].ID, evs[2].ID} {
		blk := rd.next(t)
		if !strings.Contains(blk, "id: "+want) || !strings.Contains(blk, "event: event") {
			t.Fatalf("replay block %q want %s", blk, want)
		}
	}
	if blk := rd.next(t); blk != ": ok\n" {
		t.Fatalf("expected ok comment, got %q", blk)
	}
	// wait until the subscriber is registered then publish live
	live := mustPublish(t, s, contracts.Event{Type: "live", Category: "health"})
	mustPublish(t, s, contracts.Event{Type: "filtered-out", Category: "audit"})
	sawLive, sawPing := false, false
	for i := 0; i < 10 && !(sawLive && sawPing); i++ {
		blk := rd.next(t)
		if strings.Contains(blk, "id: "+live.ID) {
			var ev contracts.Event
			data := blk[strings.Index(blk, "data: ")+6:]
			if err := json.Unmarshal([]byte(strings.TrimSpace(data)), &ev); err != nil || ev.Type != "live" {
				t.Fatalf("live payload %q: %v", data, err)
			}
			sawLive = true
		}
		if strings.Contains(blk, "filtered-out") {
			t.Fatal("filter not applied to stream")
		}
		if blk == ": ping\n" {
			sawPing = true
		}
	}
	if !sawLive || !sawPing {
		t.Fatalf("live=%v ping=%v", sawLive, sawPing)
	}
	cancel()
	// handler must unregister after client goes away
	deadline := time.Now().Add(2 * time.Second)
	for s.Stats().Subscribers != 0 {
		if time.Now().After(deadline) {
			t.Fatal("subscription leaked after disconnect")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSSELastEventIDAndErrors(t *testing.T) {
	s := NewMemStore(Options{MaxSubscribers: 1})
	a := mustPublish(t, s, contracts.Event{Type: "a"})
	b := mustPublish(t, s, contracts.Event{Type: "b"})
	srv := newServer(t, s, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resp, rd := openStream(t, ctx, srv.URL+"/api/v1/events/stream", map[string]string{"Last-Event-ID": a.ID})
	defer resp.Body.Close()
	if blk := rd.next(t); !strings.Contains(blk, "id: "+b.ID) {
		t.Fatalf("Last-Event-ID replay: %q", blk)
	}
	// second stream exceeds MaxSubscribers -> 429
	if code := getJSON(t, srv.URL+"/api/v1/events/stream", nil); code != http.StatusTooManyRequests {
		t.Fatalf("over limit: %d", code)
	}
	if code := getJSON(t, srv.URL+"/api/v1/events/stream?min_severity=bad", nil); code != 400 {
		t.Fatalf("bad filter: %d", code)
	}
}

// noFlushWriter does not implement http.Flusher.
type noFlushWriter struct {
	h    http.Header
	code int
	buf  bytes.Buffer
}

func (w *noFlushWriter) Header() http.Header         { return w.h }
func (w *noFlushWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }
func (w *noFlushWriter) WriteHeader(c int)           { w.code = c }

func TestSSENoFlusher(t *testing.T) {
	a := &API{Store: NewMemStore(Options{})}
	w := &noFlushWriter{h: http.Header{}}
	a.stream(w, httptest.NewRequest("GET", "/api/v1/events/stream", nil))
	if w.code != http.StatusServiceUnavailable {
		t.Fatalf("code %d", w.code)
	}
}

// gateWriter lets the first write through then blocks writes until released.
type gateWriter struct {
	h       http.Header
	mu      sync.Mutex
	buf     bytes.Buffer
	writes  int
	first   chan struct{}
	gate    chan struct{}
	onceFst sync.Once
}

func (w *gateWriter) Header() http.Header { return w.h }
func (w *gateWriter) WriteHeader(int)     {}
func (w *gateWriter) Flush()              {}
func (w *gateWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.writes++
	n := w.writes
	w.mu.Unlock()
	if n == 1 {
		w.onceFst.Do(func() { close(w.first) })
	} else {
		<-w.gate
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}
func (w *gateWriter) String() string { w.mu.Lock(); defer w.mu.Unlock(); return w.buf.String() }

func TestSSEGapOnSlowClient(t *testing.T) {
	s := NewMemStore(Options{})
	a := &API{Store: s, Heartbeat: time.Hour}
	w := &gateWriter{h: http.Header{}, first: make(chan struct{}), gate: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("GET", "/api/v1/events/stream", nil).WithContext(ctx)
	done := make(chan struct{})
	go func() { a.stream(w, req); close(done) }()
	<-w.first // ": ok" written; subscribed
	for i := 0; i < 300; i++ {
		mustPublish(t, s, contracts.Event{Type: "burst"})
	}
	if s.Stats().Dropped == 0 {
		t.Fatal("expected drops while client is blocked")
	}
	close(w.gate)
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(w.String(), "event: gap") {
		if time.Now().After(deadline) {
			t.Fatalf("no gap event in output")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	out := w.String()
	if !strings.Contains(out, `"dropped":`) {
		t.Fatalf("gap payload missing: %q", out[:200])
	}
	_ = io.Discard
}
