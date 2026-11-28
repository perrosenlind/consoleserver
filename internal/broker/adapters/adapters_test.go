package adapters

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

type fakeAgent struct {
	mu      sync.Mutex
	ports   []contracts.PortInfo
	events  []contracts.HostEvent
	listErr error
	evErr   error
	polls   int
	notify  chan struct{}
}

func newAgent() *fakeAgent { return &fakeAgent{notify: make(chan struct{}, 64)} }

func (f *fakeAgent) ListPorts(context.Context) ([]contracts.PortInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]contracts.PortInfo(nil), f.ports...), f.listErr
}

func (f *fakeAgent) Events(ctx context.Context, since uint64, wait time.Duration) ([]contracts.HostEvent, error) {
	f.mu.Lock()
	f.polls++
	if f.evErr != nil {
		err := f.evErr
		f.mu.Unlock()
		return nil, err
	}
	var out []contracts.HostEvent
	for _, e := range f.events {
		if e.Seq > since || since > f.head() {
			out = append(out, e)
		}
	}
	f.mu.Unlock()
	if len(out) > 0 || wait < 0 {
		return out, nil
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-f.notify:
		return f.Events(ctx, since, -1)
	case <-time.After(wait):
		return nil, nil
	}
}

func (f *fakeAgent) head() uint64 {
	var m uint64
	for _, e := range f.events {
		m = max(m, e.Seq)
	}
	return m
}

func (f *fakeAgent) set(ports []contracts.PortInfo, ev ...contracts.HostEvent) {
	f.mu.Lock()
	f.ports = ports
	f.events = append(f.events, ev...)
	f.mu.Unlock()
	f.notify <- struct{}{}
}

func port(key, dev string) contracts.PortInfo {
	return contracts.PortInfo{Key: key, Present: true, DevNode: dev,
		Identity: contracts.AdapterIdentity{Key: key, VendorID: "0403", ProductID: "6001", SerialNumber: "FT000001"}}
}

func openDB(t *testing.T) *db.DB {
	t.Helper()
	d, err := db.Open(context.Background(), db.Options{DSN: filepath.Join(t.TempDir(), "csd.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestNextName(t *testing.T) {
	if NextName(nil) != "CONSOLE-01" {
		t.Fatal(NextName(nil))
	}
	all := []contracts.Adapter{{Name: "CONSOLE-01"}, {Name: "console-03"}, {Name: "LAB"}, {Name: "CONSOLE-x"}}
	if NextName(all) != "CONSOLE-02" {
		t.Fatal(NextName(all))
	}
}

func TestResyncLifecycle(t *testing.T) {
	ctx := context.Background()
	d := openDB(t)
	ag := newAgent()
	var changes [][]contracts.Adapter
	s := &Sync{DB: d, Agent: ag, Logger: quiet(), OnChange: func(_ context.Context, all []contracts.Adapter) { changes = append(changes, all) }}
	ag.ports = []contracts.PortInfo{port("usb-serial:0403:6001:FT000001", "/dev/ttyUSB0"), port("usb-serial:0403:6001:FT000002", "/dev/ttyUSB1"),
		{Key: "pty:abc", Present: true}, {Key: "usb-path:x", Present: false}}
	if err := s.Resync(ctx); err != nil {
		t.Fatal(err)
	}
	all, _ := d.Adapters().List(ctx, db.AdapterFilter{})
	if len(all) != 2 || all[0].Name != "CONSOLE-01" || all[1].Name != "CONSOLE-02" || all[0].Configured || all[0].State != contracts.AdapterPresent {
		t.Fatalf("%+v", all)
	}
	// Unplug one, rename the other by the app: names are kept.
	if _, err := d.Adapters().UpdateConfig(ctx, all[0].ID, db.AdapterConfig{Name: ptr("CORE-SW")}); err != nil {
		t.Fatal(err)
	}
	ag.ports = ag.ports[:1]
	if err := s.Resync(ctx); err != nil {
		t.Fatal(err)
	}
	a2, _ := d.Adapters().GetByKey(ctx, "usb-serial:0403:6001:FT000002")
	if a2.State != contracts.AdapterAbsent || a2.DevNode != "" {
		t.Fatalf("%+v", a2)
	}
	// A third adapter takes the lowest free number.
	ag.ports = append(ag.ports, port("usb-serial:0403:6001:FT000003", "/dev/ttyUSB2"))
	if err := s.Resync(ctx); err != nil {
		t.Fatal(err)
	}
	a3, _ := d.Adapters().GetByKey(ctx, "usb-serial:0403:6001:FT000003")
	if a3.Name != "CONSOLE-01" {
		t.Fatal(a3.Name)
	}
	// Re-plug increments reconnect count.
	ag.ports = append(ag.ports, port("usb-serial:0403:6001:FT000002", "/dev/ttyUSB1"))
	_ = s.Resync(ctx)
	a2, _ = d.Adapters().GetByKey(ctx, "usb-serial:0403:6001:FT000002")
	if a2.State != contracts.AdapterPresent || a2.ReconnectCount != 1 || a2.Name != "CONSOLE-02" {
		t.Fatalf("%+v", a2)
	}
	if len(changes) != 4 {
		t.Fatal(len(changes))
	}
	ag.listErr = errors.New("agent down")
	if err := s.Resync(ctx); err == nil {
		t.Fatal("expected error")
	}
}

func ptr[T any](v T) *T { return &v }

func TestRunFollowsEvents(t *testing.T) {
	d := openDB(t)
	ag := newAgent()
	ag.events = []contracts.HostEvent{{Seq: 1, Type: "health.sample"}}
	changed := make(chan []contracts.Adapter, 16)
	s := &Sync{DB: d, Agent: ag, Logger: quiet(), Wait: 50 * time.Millisecond, Backoff: 10 * time.Millisecond,
		OnChange: func(_ context.Context, all []contracts.Adapter) { changed <- all }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	waitFor(t, changed, 0)
	if s.Cursor() != 1 {
		t.Fatal(s.Cursor())
	}
	ag.set([]contracts.PortInfo{port("usb-serial:0403:6001:FT000001", "/dev/ttyUSB0")},
		contracts.HostEvent{Seq: 2, Type: "adapter.added", Key: "usb-serial:0403:6001:FT000001"})
	waitFor(t, changed, 1)
	// Irrelevant events do not trigger a resync; a gap does.
	ag.set(ag.ports, contracts.HostEvent{Seq: 3, Type: "health.undervoltage"})
	ag.set(nil, contracts.HostEvent{Seq: 4, Type: "events.gap"})
	all := waitFor(t, changed, 1)
	if all[0].State != contracts.AdapterAbsent {
		t.Fatalf("%+v", all)
	}
	// Agent restart: seqs restart below the cursor.
	ag.mu.Lock()
	ag.events = []contracts.HostEvent{{Seq: 1, Type: "agent.started"}}
	ag.ports = []contracts.PortInfo{port("usb-serial:0403:6001:FT000001", "/dev/ttyUSB3")}
	ag.mu.Unlock()
	ag.notify <- struct{}{}
	all = waitFor(t, changed, 1)
	if all[0].DevNode != "/dev/ttyUSB3" {
		t.Fatalf("%+v", all)
	}
	// Poll errors force a resync after backoff.
	ag.mu.Lock()
	ag.evErr = errors.New("down")
	ag.mu.Unlock()
	ag.notify <- struct{}{}
	time.Sleep(3 * minPoll)
	ag.mu.Lock()
	ag.evErr = nil
	ag.mu.Unlock()
	waitFor(t, changed, 1)
}

func waitFor(t *testing.T, ch chan []contracts.Adapter, n int) []contracts.Adapter {
	t.Helper()
	select {
	case all := <-ch:
		if len(all) != n {
			t.Fatalf("got %d adapters want %d: %+v", len(all), n, all)
		}
		return all
	case <-time.After(testutil.Timeout(t)):
		t.Fatal("no change")
	}
	return nil
}

func TestResolver(t *testing.T) {
	ctx := context.Background()
	d := openDB(t)
	a, _, err := d.Adapters().MarkPresent(ctx, contracts.AdapterIdentity{Key: "usb-serial:0403:6001:FT000001"}, "/dev/ttyUSB0", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	r := Resolver{DB: d}
	for _, target := range []string{a.ID, "usb-serial:0403:6001:FT000001"} {
		info, err := r.ResolveAdapter(ctx, target)
		if err != nil || info.ID != a.ID || info.Key != "usb-serial:0403:6001:FT000001" || info.Settings.Baud == 0 || info.Name != a.ID {
			t.Fatalf("%+v %v", info, err)
		}
	}
	if _, err := r.ResolveAdapter(ctx, ""); err == nil {
		t.Fatal("empty")
	}
	if _, err := r.ResolveAdapter(ctx, "nope"); err == nil {
		t.Fatal("unknown")
	}
	bg := true
	_, _ = d.Adapters().UpdateConfig(ctx, a.ID, db.AdapterConfig{BackgroundLog: &bg, Name: ptr("CONSOLE-07"), Settings: &contracts.SerialSettings{Baud: 115200, DataBits: 8, Parity: "none", StopBits: 1, Flow: "none"}})
	info, _ := r.ResolveAdapter(ctx, a.ID)
	if !info.BackgroundLogging || info.Name != "CONSOLE-07" || info.Settings.Baud != 115200 {
		t.Fatalf("%+v", info)
	}
	if byn, err := r.ResolveAdapter(ctx, "console-07"); err != nil || byn.ID != a.ID {
		t.Fatal(byn, err)
	}
	d.Close()
	if _, err := r.ResolveAdapter(ctx, "x"); err == nil {
		t.Fatal("closed db")
	}
}
