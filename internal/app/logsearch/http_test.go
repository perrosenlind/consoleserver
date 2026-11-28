package logsearch

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestLimiter(t *testing.T) {
	l := NewLimiter(0)
	r1, err := l.Acquire("a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Acquire("a"); !isCode(err, contracts.ErrResourceLimit) {
		t.Fatalf("same client = %v", err)
	}
	r2, err := l.Acquire("b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Acquire("c"); !isCode(err, contracts.ErrResourceLimit) {
		t.Fatalf("global = %v", err)
	}
	r1()
	r1() // idempotent
	r3, err := l.Acquire("c")
	if err != nil {
		t.Fatal(err)
	}
	r2()
	r3()
	if len(l.active) != 0 || len(l.global) != 0 {
		t.Fatalf("leak: %v %d", l.active, len(l.global))
	}
	// Concurrent use is race-free.
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if rel, err := l.Acquire(string(rune('a' + i))); err == nil {
				rel()
			}
		}(i)
	}
	wg.Wait()
}

func isCode(err error, code contracts.ErrorCode) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) && ce.Code == code
}

func TestRunUsesLimiter(t *testing.T) {
	s := &Searcher{Dir: t.TempDir()}
	if _, err := s.Run(context.Background(), "c", Query{Query: "x"}); err != nil {
		t.Fatal(err)
	}
	rel, _ := s.Limiter.Acquire("c")
	defer rel()
	if _, err := s.Run(context.Background(), "c", Query{Query: "x"}); !isCode(err, contracts.ErrResourceLimit) {
		t.Fatalf("busy = %v", err)
	}
}

func do(t *testing.T, h http.Handler, method, path, body string, hdr map[string]string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return rec, m
}

func TestHTTP(t *testing.T) {
	dir := fixture(t)
	h := NewHandler(&Searcher{Dir: dir})
	mux := http.NewServeMux()
	h.Register(mux)

	rec, m := do(t, mux, "POST", "/api/v1/search", `{"query":"error","case_insensitive":true,"context":1,"max_results":2}`, nil)
	if rec.Code != 200 || len(m["hits"].([]any)) != 2 || m["next_cursor"] == "" || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("search = %d %v", rec.Code, m)
	}
	rec, m = do(t, mux, "POST", "/api/v1/search", `{"query":"error","nope":1}`, nil)
	if rec.Code != 400 || m["error"].(map[string]any)["code"] != "invalid_argument" {
		t.Fatalf("unknown field = %d %v", rec.Code, m)
	}
	rec, _ = do(t, mux, "POST", "/api/v1/search", `{"query":"("," regex":true}`, nil)
	if rec.Code != 400 {
		t.Fatalf("bad = %d", rec.Code)
	}
	rec, _ = do(t, mux, "POST", "/api/v1/search", `{"query":"(","regex":true}`, nil)
	if rec.Code != 400 {
		t.Fatalf("bad regex = %d", rec.Code)
	}
	rec, _ = do(t, mux, "POST", "/api/v1/search", `{"query":"`+strings.Repeat("a", 70<<10)+`"}`, nil)
	if rec.Code != 400 {
		t.Fatalf("huge body = %d", rec.Code)
	}
	rec, m = do(t, mux, "GET", "/api/v1/search/presets", "", nil)
	if rec.Code != 200 || len(m["items"].([]any)) != 6 {
		t.Fatalf("presets = %d %v", rec.Code, m)
	}
	// Busy client -> 429, keyed by header and by remote address.
	for _, hdr := range []map[string]string{{"X-CSD-Client-Id": "web-1"}, nil} {
		key := h.clientKey(httptest.NewRequest("GET", "/", nil))
		if hdr != nil {
			key = "id:web-1"
		}
		rel, err := h.Searcher.limiter().Acquire(key)
		if err != nil {
			t.Fatal(err)
		}
		rec, m = do(t, mux, "POST", "/api/v1/search", `{"query":"x"}`, hdr)
		rel()
		if rec.Code != 429 {
			t.Fatalf("busy %v = %d %v", hdr, rec.Code, m)
		}
	}
	// Authorization hook and custom client key.
	h.Authorize = func(r *http.Request, action string) error {
		if action != "logs.search" {
			t.Errorf("action = %q", action)
		}
		return contracts.Errf(contracts.ErrForbidden, "no")
	}
	if rec, _ := do(t, mux, "POST", "/api/v1/search", `{"query":"x"}`, nil); rec.Code != 403 {
		t.Fatalf("forbidden = %d", rec.Code)
	}
	if rec, _ := do(t, mux, "GET", "/api/v1/search/presets", "", nil); rec.Code != 403 {
		t.Fatalf("forbidden presets = %d", rec.Code)
	}
	h.Authorize = func(*http.Request, string) error { return nil }
	h.ClientKey = func(*http.Request) string { return "fixed" }
	if rec, _ := do(t, mux, "POST", "/api/v1/search", `{"query":"x"}`, nil); rec.Code != 200 {
		t.Fatalf("custom key = %d", rec.Code)
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "garbage"
	if k := (&Handler{}).clientKey(req); k != "addr:garbage" {
		t.Fatalf("key = %q", k)
	}
}

func TestStatusOfAndWriteError(t *testing.T) {
	for code, want := range map[contracts.ErrorCode]int{
		contracts.ErrNotFound: 404, contracts.ErrInvalid: 400, contracts.ErrConflict: 409, contracts.ErrLocked: 409,
		contracts.ErrTXDenied: 409, contracts.ErrRiskBlocked: 403, contracts.ErrForbidden: 403,
		contracts.ErrApprovalRequired: 202, contracts.ErrResourceLimit: 429, contracts.ErrUnavailable: 503,
		contracts.ErrInternal: 500,
	} {
		if got := StatusOf(code); got != want {
			t.Errorf("StatusOf(%s) = %d", code, got)
		}
	}
	rec := httptest.NewRecorder()
	WriteError(rec, errors.New("secret detail"))
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("plain error = %d %s", rec.Code, rec.Body)
	}
}
