package brokerclient

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestNewValidation(t *testing.T) {
	for _, u := range []string{"ftp://x", "://bad"} {
		if _, err := New(u, nil, Options{}); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	c, err := New("https://127.0.0.1:7444/", &tls.Config{}, Options{HTTPClient: &http.Client{Timeout: time.Second}})
	if err != nil || c.hc.Timeout != 15*time.Second || c.stream.Timeout != 0 {
		t.Fatal(err)
	}
	if _, err := New("https://127.0.0.1:7444", &tls.Config{}, Options{}); err != nil {
		t.Fatal(err)
	}
	for st, want := range map[int]contracts.ErrorCode{400: contracts.ErrInvalid, 403: contracts.ErrForbidden, 409: contracts.ErrConflict, 429: contracts.ErrResourceLimit, 418: contracts.ErrInternal} {
		if CodeForStatus(st) != want {
			t.Errorf("%d", st)
		}
	}
}

func TestPageEnvelopeAndCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/broker/v1/sessions":
			writeJSON(w, 200, contracts.Page[contracts.Session]{Items: []contracts.Session{{ID: "p1"}}})
		case "/broker/v1/sessions/bad":
			_, _ = w.Write([]byte("[nonsense"))
		case "/broker/v1/sessions/bad/log":
			writeJSON(w, 404, map[string]any{"error": contracts.Errf(contracts.ErrNotFound, "no log")})
		}
	}))
	defer srv.Close()
	c, _ := New(srv.URL, nil, Options{})
	ss, err := c.ListSessions(context.Background())
	if err != nil || len(ss) != 1 || ss[0].ID != "p1" {
		t.Fatal(ss, err)
	}
	if _, err := c.GetSession(context.Background(), "bad"); !IsCode(err, contracts.ErrInternal) {
		t.Fatal(err)
	}
	if _, _, err := c.ExportLog(context.Background(), "bad", time.Time{}, time.Now(), ""); !IsCode(err, contracts.ErrNotFound) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.ListSessions(ctx); err != context.Canceled {
		t.Fatal(err)
	}
	if _, err := c.Attach(ctx, "s", contracts.Principal{}, 0, false); err != context.Canceled {
		t.Fatal(err)
	}
	if _, _, err := c.ExportLog(ctx, "s", time.Time{}, time.Time{}, ""); err != context.Canceled {
		t.Fatal(err)
	}
	dead, _ := New("http://127.0.0.1:1", nil, Options{})
	if _, err := dead.Attach(context.Background(), "s", contracts.Principal{}, 0, false); !IsCode(err, contracts.ErrUnavailable) {
		t.Fatal(err)
	}
}
