package server

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"
	"time"
)

func TestServiceFilter(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	cases := []struct {
		svc, path string
		want      int
	}{
		{"web", "/", 204}, {"", "/mcp", 204},
		{ServiceAPI, "/api/v1/health", 204}, {ServiceAPI, "/healthz", 204}, {ServiceAPI, "/mcp", 404}, {ServiceAPI, "/", 404},
		{ServiceMCP, "/mcp", 204}, {ServiceMCP, "/api/v1/health", 404}, {ServiceMCP, "/healthz", 204},
	}
	for _, c := range cases {
		w := httptest.NewRecorder()
		serviceFilter(c.svc, ok).ServeHTTP(w, httptest.NewRequest("GET", c.path, nil))
		if w.Code != c.want {
			t.Errorf("%s %s: %d", c.svc, c.path, w.Code)
		}
	}
}

func TestBindRetry(t *testing.T) {
	s := &Server{cfg: Config{BindRetry: -1}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ln, err := s.bind(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	// 192.0.2.1 (TEST-NET-1) is not configured locally: EADDRNOTAVAIL
	// (unless IP_FREEBIND lets the bind succeed on Linux).
	old := bindRetryInterval
	bindRetryInterval = 5 * time.Millisecond
	t.Cleanup(func() { bindRetryInterval = old })
	s.cfg.BindRetry = 30 * time.Millisecond
	start := time.Now()
	ln, err = s.bind(context.Background(), "192.0.2.1:0")
	if err == nil {
		ln.Close() // freebind
		return
	}
	var se syscall.Errno
	if !errorsAs(err, &se) || se != syscall.EADDRNOTAVAIL {
		t.Skip("platform returned", err)
	}
	if time.Since(start) < 25*time.Millisecond {
		t.Fatal("did not retry")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.cfg.BindRetry = time.Hour
	if _, err := s.bind(ctx, "192.0.2.1:0"); err == nil {
		t.Fatal("expected error after cancel")
	}
}

func errorsAs(err error, se *syscall.Errno) bool {
	for err != nil {
		if e, ok := err.(syscall.Errno); ok {
			*se = e
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func TestRunOnStarted(t *testing.T) {
	started := make(chan struct{})
	s, err := New(Config{Listeners: []Listener{{Address: "127.0.0.1:0", TLS: TLSPlain, Service: ServiceAPI}},
		OnStarted: func() { close(started) }}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("OnStarted not called")
	}
	addr := s.Addrs()[0].String()
	res, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatal(res.StatusCode)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var _ net.Addr = s.Addrs()[0]
}
