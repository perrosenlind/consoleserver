package wiring

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/server"
)

type fakeAP struct {
	mu   sync.Mutex
	host string
	ok   bool
	err  error
}

func (f *fakeAP) FallbackAPHost(context.Context) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.host, f.ok, f.err
}

func (f *fakeAP) set(host string, ok bool, err error) {
	f.mu.Lock()
	f.host, f.ok, f.err = host, ok, err
	f.mu.Unlock()
}

type fakeCtl struct {
	mu     sync.Mutex
	active map[string]server.Listener
	adds   int
	fail   bool
}

func (c *fakeCtl) AddListener(_ context.Context, l server.Listener) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail {
		return errors.New("bind")
	}
	c.adds++
	c.active[l.Address] = l
	return nil
}

func (c *fakeCtl) RemoveListener(a string) {
	c.mu.Lock()
	delete(c.active, a)
	c.mu.Unlock()
}

func (c *fakeCtl) snapshot() map[string]server.Listener {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]server.Listener{}
	for k, v := range c.active {
		out[k] = v
	}
	return out
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

func TestReconcileFallbackAP(t *testing.T) {
	ap := &fakeAP{}
	ctl := &fakeCtl{active: map[string]server.Listener{}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		ReconcileFallbackAP(ctx, ap, ctl, server.Listener{Service: "web", Address: "127.0.0.1:8443", TLS: server.TLSPlain}, 5*time.Millisecond, quiet())
		close(done)
	}()
	ap.set("192.0.2.1", true, nil)
	waitFor(t, func() bool { _, ok := ctl.snapshot()["192.0.2.1:8443"]; return ok })
	if l := ctl.snapshot()["192.0.2.1:8443"]; l.TLS != server.TLSSelfSigned || l.Service != "web" {
		t.Fatal(l)
	}
	ap.set("", false, errors.New("agent down")) // transient: keep
	time.Sleep(20 * time.Millisecond)
	if len(ctl.snapshot()) != 1 {
		t.Fatal("removed on transient error")
	}
	ap.set("198.51.100.1", true, nil) // address moved
	waitFor(t, func() bool { _, ok := ctl.snapshot()["198.51.100.1:8443"]; return ok && len(ctl.snapshot()) == 1 })
	ap.set("", false, nil) // opted out
	waitFor(t, func() bool { return len(ctl.snapshot()) == 0 })
	ap.set("192.0.2.1", true, nil)
	waitFor(t, func() bool { return len(ctl.snapshot()) == 1 })
	cancel()
	<-done
	if len(ctl.snapshot()) != 0 {
		t.Fatal("not removed on stop")
	}

	// bind failure retried on the next tick; bad primary returns at once
	ctl2 := &fakeCtl{active: map[string]server.Listener{}, fail: true}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	ReconcileFallbackAP(ctx2, ap, ctl2, server.Listener{Address: "127.0.0.1:1", TLS: server.TLSSelfSigned}, 5*time.Millisecond, quiet())
	ReconcileFallbackAP(context.Background(), ap, ctl2, server.Listener{Address: "nope"}, 0, quiet())
	if portOf("192.0.2.1:443") != 443 || portOf("x") != 0 {
		t.Fatal("portOf")
	}
}
