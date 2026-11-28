package diff

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type fakeSource map[string]string

func (f fakeSource) ReadText(_ context.Context, path string) (string, error) {
	switch path {
	case "boom":
		return "", errors.New("disk on fire")
	case "denied":
		return "", contracts.Errf(contracts.ErrForbidden, "nope")
	}
	s, ok := f[path]
	if !ok {
		return "", fmt.Errorf("open %s: %w", path, fs.ErrNotExist)
	}
	return s, nil
}

func newServer(t *testing.T, h *Handler) *httptest.Server {
	t.Helper()
	if h.Log == nil {
		h.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func post(t *testing.T, srv *httptest.Server, body, accept string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/diff", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func TestHandlerSideBySide(t *testing.T) {
	src := fakeSource{"configs/a.conf": "a\nb\n", "configs/b.conf": "a\nc\n"}
	srv := newServer(t, NewHandler(src))

	tests := []struct {
		name       string
		body       string
		wantLabels [2]string
		wantStats  Stats
	}{
		{"file vs file", `{"left":{"path":"configs/a.conf"},"right":{"path":"configs/b.conf"}}`,
			[2]string{"configs/a.conf", "configs/b.conf"}, Stats{Equal: 1, Modified: 1}},
		{"file vs text", `{"left":{"path":"configs/a.conf","label":"running"},"right":{"text":"a\nb\n"}}`,
			[2]string{"running", "right"}, Stats{Equal: 2}},
		{"text vs text explicit format", `{"left":{"text":""},"right":{"text":"x","label":"R"},"format":"side_by_side"}`,
			[2]string{"left", "R"}, Stats{Added: 1}},
		{"ignore options", `{"left":{"text":"# a\nx  y\n"},"right":{"text":"# b\nx y\n"},"ignore_whitespace":true,"ignore_comments":true,"vendor":"fortinet"}`,
			[2]string{"left", "right"}, Stats{Equal: 1, Ignored: 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, b := post(t, srv, tt.body, "")
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d: %s", resp.StatusCode, b)
			}
			if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
				t.Fatalf("content-type %q", ct)
			}
			var res Result
			if err := json.Unmarshal(b, &res); err != nil {
				t.Fatal(err)
			}
			if res.LeftLabel != tt.wantLabels[0] || res.RightLabel != tt.wantLabels[1] {
				t.Fatalf("labels %q %q", res.LeftLabel, res.RightLabel)
			}
			if res.Stats != tt.wantStats {
				t.Fatalf("stats %+v", res.Stats)
			}
		})
	}
}

func TestHandlerUnified(t *testing.T) {
	srv := newServer(t, &Handler{})
	body := `{"left":{"text":"a\nb\n","label":"old"},"right":{"text":"a\nc\n","label":"new"},"format":"unified","context":0}`
	want := "--- old\n+++ new\n@@ -2 +2 @@\n-b\n+c\n"

	resp, b := post(t, srv, body, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, b)
	}
	var res UnifiedResult
	if err := json.Unmarshal(b, &res); err != nil {
		t.Fatal(err)
	}
	if res.Text != want || res.Stats.Modified != 1 {
		t.Fatalf("got %+v", res)
	}

	resp, b = post(t, srv, body, "text/html;q=0.9, text/plain; q=0.8")
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("status %d ct %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if string(b) != want {
		t.Fatalf("text body %q", b)
	}

	// Default context is 3.
	resp, b = post(t, srv, `{"left":{"text":"1\n2\n3\n4\n5\n"},"right":{"text":"1\n2\n3\n4\nX\n"},"format":"unified"}`, "text/plain")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), "@@ -2,4 +2,4 @@") {
		t.Fatalf("default context: %s", b)
	}
}

func TestHandlerErrors(t *testing.T) {
	src := fakeSource{"a": "x"}
	tests := []struct {
		name   string
		h      *Handler
		body   string
		status int
		code   contracts.ErrorCode
	}{
		{"bad json", NewHandler(src), `{`, 400, contracts.ErrInvalid},
		{"unknown field", NewHandler(src), `{"lft":{}}`, 400, contracts.ErrInvalid},
		{"bad format", NewHandler(src), `{"left":{"text":""},"right":{"text":""},"format":"html"}`, 400, contracts.ErrInvalid},
		{"both path and text", NewHandler(src), `{"left":{"path":"a","text":"x"},"right":{"text":""}}`, 400, contracts.ErrInvalid},
		{"neither", NewHandler(src), `{"left":{"text":""},"right":{}}`, 400, contracts.ErrInvalid},
		{"no source", &Handler{}, `{"left":{"path":"a"},"right":{"text":""}}`, 503, contracts.ErrUnavailable},
		{"not found", NewHandler(src), `{"left":{"text":""},"right":{"path":"missing"}}`, 404, contracts.ErrNotFound},
		{"source contracts error", NewHandler(src), `{"left":{"path":"denied"},"right":{"text":""}}`, 403, contracts.ErrForbidden},
		{"source generic error", NewHandler(src), `{"left":{"path":"boom"},"right":{"text":""}}`, 500, contracts.ErrInternal},
		{"negative context", NewHandler(src), `{"left":{"text":"a"},"right":{"text":"b"},"format":"unified","context":-1}`, 400, contracts.ErrInvalid},
		{"bad vendor side_by_side", NewHandler(src), `{"left":{"text":"a"},"right":{"text":"b"},"ignore_comments":true,"vendor":"x"}`, 400, contracts.ErrInvalid},
		{"input over limit", &Handler{Limits: Options{MaxBytes: 4}}, `{"left":{"text":"abcde"},"right":{"text":""}}`, 429, contracts.ErrResourceLimit},
		{"body over limit", &Handler{Limits: Options{MaxBytes: 1}}, `{"left":{"text":"` + strings.Repeat("a", 70<<10) + `"},"right":{"text":""}}`, 429, contracts.ErrResourceLimit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newServer(t, tt.h)
			resp, b := post(t, srv, tt.body, "")
			if resp.StatusCode != tt.status {
				t.Fatalf("status %d, want %d: %s", resp.StatusCode, tt.status, b)
			}
			var env struct {
				Error contracts.Error `json:"error"`
			}
			if err := json.Unmarshal(b, &env); err != nil {
				t.Fatalf("%v: %s", err, b)
			}
			if env.Error.Code != tt.code {
				t.Fatalf("code %q, want %q", env.Error.Code, tt.code)
			}
			if tt.code == contracts.ErrInternal && strings.Contains(string(b), "fire") {
				t.Fatal("internal error details leaked")
			}
		})
	}
}

func TestHandlerMethodNotAllowed(t *testing.T) {
	srv := newServer(t, &Handler{})
	resp, err := http.Get(srv.URL + "/api/v1/diff")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestHandlerDefaultLogger(t *testing.T) {
	if (&Handler{}).logger() != slog.Default() {
		t.Fatal("expected default logger")
	}
	l := slog.New(slog.NewTextHandler(io.Discard, nil))
	if (&Handler{Log: l}).logger() != l {
		t.Fatal("expected configured logger")
	}
}

func TestHTTPStatus(t *testing.T) {
	tests := map[contracts.ErrorCode]int{
		contracts.ErrNotFound:         404,
		contracts.ErrInvalid:          400,
		contracts.ErrConflict:         409,
		contracts.ErrLocked:           409,
		contracts.ErrTXDenied:         409,
		contracts.ErrRiskBlocked:      403,
		contracts.ErrForbidden:        403,
		contracts.ErrApprovalRequired: 202,
		contracts.ErrResourceLimit:    429,
		contracts.ErrUnavailable:      503,
		contracts.ErrInternal:         500,
		"something_else":              500,
	}
	for code, want := range tests {
		if got := httpStatus(code); got != want {
			t.Errorf("httpStatus(%s) = %d, want %d", code, got, want)
		}
	}
}

func TestAcceptsTextPlain(t *testing.T) {
	tests := map[string]bool{
		"":                             false,
		"application/json":             false,
		"text/plain":                   true,
		"TEXT/PLAIN;charset=utf-8":     true,
		"application/json, text/plain": true,
		"text/plainx":                  false,
	}
	for accept, want := range tests {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.Header.Set("Accept", accept)
		if got := acceptsTextPlain(r); got != want {
			t.Errorf("acceptsTextPlain(%q) = %v", accept, got)
		}
	}
}
