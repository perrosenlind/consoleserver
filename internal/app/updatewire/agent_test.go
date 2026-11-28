package updatewire

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type agentReq struct {
	Method, Path, Query string
	Body                map[string]any
}

// fakeAgent is an httptest host agent: responses per "METHOD path", requests are recorded.
type fakeAgent struct {
	mu    sync.Mutex
	reqs  []agentReq
	resp  map[string]func(w http.ResponseWriter)
	srv   *httptest.Server
	agent *HTTPAgent
}

func newFakeAgent(t *testing.T) *fakeAgent {
	t.Helper()
	f := &fakeAgent{resp: map[string]func(w http.ResponseWriter){}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(b, &body)
		f.mu.Lock()
		f.reqs = append(f.reqs, agentReq{r.Method, r.URL.Path, r.URL.RawQuery, body})
		h := f.resp[r.Method+" "+r.URL.Path]
		f.mu.Unlock()
		if h == nil {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{}"))
			return
		}
		h(w)
	}))
	t.Cleanup(f.srv.Close)
	a, err := NewHTTPAgent(f.srv.URL+"/", f.srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	f.agent = a
	return f
}

func (f *fakeAgent) on(key string, status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resp[key] = func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func (f *fakeAgent) last() agentReq {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reqs[len(f.reqs)-1]
}

func code(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func TestNewHTTPAgent(t *testing.T) {
	for _, u := range []string{"ftp://x", "http://", "://bad", "unix:/x"} {
		if _, err := NewHTTPAgent(u, nil); err == nil {
			t.Errorf("%q: want error", u)
		}
	}
	hc := &http.Client{Timeout: time.Second}
	a, err := NewHTTPAgent("https://127.0.0.1:7443", hc)
	if err != nil {
		t.Fatal(err)
	}
	if a.hc == hc || a.hc.Timeout != 0 || hc.Timeout != time.Second {
		t.Fatal("client must be copied with Timeout 0")
	}
	if a, err = NewHTTPAgent("http://192.0.2.10", nil); err != nil || a.hc == nil {
		t.Fatal(err)
	}
}

func TestHTTPAgentCallErrors(t *testing.T) {
	f := newFakeAgent(t)
	ctx := context.Background()
	big := `"` + strings.Repeat("x", MaxAgentBody) + `"`
	f.on("GET /big", 200, big)
	var s string
	if err := f.agent.Call(ctx, "GET", "/big", nil, &s); code(err) != contracts.ErrResourceLimit {
		t.Fatal(err)
	}
	f.on("GET /bad", 200, `{`)
	var m map[string]any
	if err := f.agent.Call(ctx, "GET", "/bad", nil, &m); code(err) != contracts.ErrInternal {
		t.Fatal(err)
	}
	f.on("GET /empty", 204, ``)
	if err := f.agent.Call(ctx, "GET", "/empty", nil, &m); err != nil {
		t.Fatal(err)
	}
	if err := f.agent.Call(ctx, "POST", "/x", func() {}, nil); code(err) != contracts.ErrInternal {
		t.Fatal("unencodable body", err)
	}
	if err := f.agent.Call(ctx, "BAD METHOD", "/x", nil, nil); code(err) != contracts.ErrInternal {
		t.Fatal("bad method", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := f.agent.Call(cctx, "GET", "/x", nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	f.srv.Close()
	if err := f.agent.Call(ctx, "GET", "/x", nil, nil); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
}

// errBody fails mid-read.
type errBody struct{}

func (errBody) Read([]byte) (int, error) { return 0, errors.New("reset") }
func (errBody) Close() error             { return nil }

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHTTPAgentReadError(t *testing.T) {
	hc := &http.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: errBody{}, Header: http.Header{}}, nil
	})}
	a, _ := NewHTTPAgent("http://192.0.2.10", hc)
	if err := a.Call(context.Background(), "GET", "/x", nil, nil); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
}
