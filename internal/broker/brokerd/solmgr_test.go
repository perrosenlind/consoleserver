package brokerd

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/backend/fake"
	"github.com/perrosenlind/consoleserver/internal/broker/session"
	"github.com/perrosenlind/consoleserver/internal/db"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := ln.Addr().String()
	ln.Close()
	return a
}

// connected reports whether the peer still holds the connection open.
func stillOpen(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	var b [1]byte
	_, err := c.Read(b[:])
	_ = c.SetReadDeadline(time.Time{})
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

func TestSOLManagerReconcile(t *testing.T) {
	fb := fake.New()
	fb.AddPort("A1")
	fb.AddPort("B1")
	mgr := session.New(session.Config{Backend: fb, SweepInterval: time.Hour})
	t.Cleanup(func() { mgr.Shutdown(context.Background()) })
	d, err := db.Open(context.Background(), db.Options{DSN: filepath.Join(t.TempDir(), "csd.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	ctx := testutil.Context(t)
	addrA, addrB, addrB2, addrC := freeAddr(t), freeAddr(t), freeAddr(t), freeAddr(t)
	cfg := []SOLSpec{{Adapter: "A1", Protocol: "raw", Address: addrA}}
	_ = d.Settings().Set(ctx, SOLSettingKey, []SOLSpec{{Adapter: "B1", Protocol: "raw", Address: addrB}})
	m := newSOLManager(ctx, mgr, d, cfg, 0, slog.New(slog.DiscardHandler))
	t.Cleanup(m.StopAll)

	res := m.Reconcile(ctx)
	if !slices.Equal(res.Started, sortedPair(addrA, addrB)) || len(res.Stopped) != 0 || m.Count() != 2 {
		t.Fatalf("%+v", res)
	}
	if got := m.Adapters(); !slices.Equal(got, []string{"A1", "B1"}) {
		t.Fatal(got)
	}
	// A client on the unrelated listener A.
	ca, err := net.Dial("tcp", addrA)
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Close()
	testutil.Eventually(t, "client attached", func() bool {
		for _, l := range m.Status() {
			if l.Address == addrA && l.Clients == 1 {
				return true
			}
		}
		return false
	})

	// The app moves B to a new port (rebind) and adds C; A is untouched.
	_ = d.Settings().Set(ctx, SOLSettingKey, []SOLSpec{{Adapter: "B1", Protocol: "raw", Address: addrB2}, {Adapter: "B1", Protocol: "rfc2217", Address: addrC}})
	res = m.Reconcile(ctx)
	if !slices.Equal(res.Unchanged, []string{addrA}) || !slices.Equal(res.Stopped, []string{addrB}) || !slices.Equal(res.Started, sortedPair(addrB2, addrC)) {
		t.Fatalf("%+v", res)
	}
	if !stillOpen(ca) {
		t.Fatal("unrelated listener's client was dropped")
	}
	if _, err := net.Dial("tcp", addrB); err == nil {
		t.Fatal("old address still listening")
	}
	for _, a := range []string{addrB2, addrC} {
		c, err := net.Dial("tcp", a)
		if err != nil {
			t.Fatal(a, err)
		}
		c.Close()
	}
	// A spec change on the same address (protocol) rebinds in place.
	_ = d.Settings().Set(ctx, SOLSettingKey, []SOLSpec{{Adapter: "B1", Protocol: "rfc2217", Address: addrB2}})
	res = m.Reconcile(ctx)
	if !slices.Contains(res.Stopped, addrB2) || !slices.Contains(res.Started, addrB2) || !slices.Contains(res.Stopped, addrC) {
		t.Fatalf("%+v", res)
	}

	// A busy address fails, and is retried by the next reconcile.
	busy, _ := net.Listen("tcp", "127.0.0.1:0")
	busyAddr := busy.Addr().String()
	_ = d.Settings().Set(ctx, SOLSettingKey, []SOLSpec{{Adapter: "B1", Protocol: "raw", Address: busyAddr}})
	res = m.Reconcile(ctx)
	if !slices.Equal(res.Failed, []string{busyAddr}) {
		t.Fatalf("%+v", res)
	}
	var failed SOLListener
	for _, l := range res.Listeners {
		if l.Address == busyAddr {
			failed = l
		}
	}
	if failed.State != "failed" || failed.Error == "" {
		t.Fatalf("%+v", failed)
	}
	busy.Close()
	if res = m.Reconcile(ctx); !slices.Equal(res.Started, []string{busyAddr}) {
		t.Fatalf("retry %+v", res)
	}

	// HTTP endpoints.
	mux := http.NewServeMux()
	m.register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/broker/v1/sol/reload", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	var body SOLReload
	_ = json.NewDecoder(resp.Body).Decode(&body)
	resp.Body.Close()
	if resp.StatusCode != 200 || len(body.Listeners) != 2 || len(body.Unchanged) != 2 {
		t.Fatalf("%d %+v", resp.StatusCode, body)
	}
	resp, err = http.Get(srv.URL + "/broker/v1/sol/listeners")
	if err != nil || resp.StatusCode != 200 {
		t.Fatal(err)
	}
	resp.Body.Close()

	m.StopAll()
	if m.Count() != 0 {
		t.Fatal("stop all")
	}
	if stillOpen(ca) {
		t.Fatal("StopAll must close clients")
	}
}

func sortedPair(a, b string) []string {
	if a > b {
		a, b = b, a
	}
	return []string{a, b}
}

// An invalid protocol never reaches sol.New (dropped by solSpecs); a
// sol.New failure is reported as failed.
func TestSOLManagerStartError(t *testing.T) {
	m := newSOLManager(context.Background(), nil, nil, nil, 0, slog.New(slog.DiscardHandler))
	r := m.start(SOLSpec{Adapter: "x", Protocol: "bogus", Address: freeAddr(t)})
	if r.err == "" {
		t.Fatal("bad protocol must fail")
	}
	<-r.done
}
