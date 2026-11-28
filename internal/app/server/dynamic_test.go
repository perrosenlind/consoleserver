package server

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"
)

func TestDynamicListeners(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	dir := t.TempDir()
	s, err := New(Config{StateDir: dir, Listeners: []Listener{{Address: "127.0.0.1:0", TLS: TLSSelfSigned}}}, ok)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.AddListener(ctx, Listener{Address: "127.0.0.2:0", TLS: TLSPlain}); err == nil {
		t.Fatal("not started")
	}
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer s.Shutdown(ctx)
	addr := freeAddr(t)
	if err := s.AddListener(ctx, Listener{Address: addr, TLS: TLSSelfSigned}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddListener(ctx, Listener{Address: addr, TLS: TLSSelfSigned}); err != nil {
		t.Fatal("duplicate must be a no-op", err)
	}
	if err := s.AddListener(ctx, Listener{Address: "127.0.0.1:0", TLS: TLSSelfSigned}); err != nil {
		t.Fatal("configured address must be a no-op", err)
	}
	if got := s.DynamicListeners(); len(got) != 1 || got[0] != addr {
		t.Fatal(got)
	}
	hc := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec
	var res *http.Response
	for i := 0; i < 50; i++ {
		if res, err = hc.Get("https://" + addr + "/"); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || res.StatusCode != 204 {
		t.Fatal(err)
	}
	res.Body.Close()
	if err := s.AddListener(ctx, Listener{Address: "0.0.0.0:1", TLS: TLSSelfSigned}); err == nil {
		t.Fatal("wildcard accepted")
	}
	s.RemoveListener(addr)
	s.RemoveListener("unknown:1")
	if len(s.DynamicListeners()) != 0 {
		t.Fatal("not removed")
	}
	// plain listener needs no provider; non-plain without any provider fails
	p, _ := New(Config{Listeners: []Listener{{Address: "127.0.0.1:0", TLS: TLSPlain}}}, ok)
	if err := p.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer p.Shutdown(ctx)
	if err := p.AddListener(ctx, Listener{Address: freeAddr(t), TLS: TLSSelfSigned}); err == nil {
		t.Fatal("no provider")
	}
	if err := p.AddListener(ctx, Listener{Address: freeAddr(t), TLS: TLSPlain}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxDynamicListeners; i++ {
		_ = p.AddListener(ctx, Listener{Address: freeAddr(t), TLS: TLSPlain})
	}
	if err := p.AddListener(ctx, Listener{Address: freeAddr(t), TLS: TLSPlain}); err == nil {
		t.Fatal("limit")
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	s := &Server{cfg: Config{BindRetry: -1}, log: discardLog()}
	ln, err := s.bind(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func discardLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
