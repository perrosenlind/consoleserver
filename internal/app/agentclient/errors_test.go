package agentclient

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestNewAndErrorPaths(t *testing.T) {
	for _, u := range []string{"ftp://x", "://bad"} {
		if _, err := New(u, nil, nil); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	statuses := map[int]contracts.ErrorCode{
		400: contracts.ErrInvalid, 404: contracts.ErrNotFound, 409: contracts.ErrConflict,
		429: contracts.ErrResourceLimit, 502: contracts.ErrUnavailable, 503: contracts.ErrUnavailable, 500: contracts.ErrInternal,
	}
	for st, want := range statuses {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(st) }))
		c, _ := New(srv.URL, nil, srv.Client())
		_, err := c.Health(context.Background())
		srv.Close()
		if ce, ok := err.(*contracts.Error); !ok || ce.Code != want || ce.Message == "" {
			t.Errorf("%d: %v", st, err)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("{bad")) }))
	defer srv.Close()
	c, _ := New(srv.URL, &tls.Config{}, nil)
	if _, err := c.USBTopology(context.Background()); err == nil {
		t.Fatal("bad json accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Events(ctx, 0, 0); err != context.Canceled {
		t.Fatalf("cancel: %v", err)
	}
	dead, _ := New("http://127.0.0.1:1", nil, nil)
	if _, err := dead.Health(context.Background()); err == nil || err.(*contracts.Error).Code != contracts.ErrUnavailable {
		t.Fatalf("unreachable: %v", err)
	}
}
