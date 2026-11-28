package bauddetect

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// fakeSub is a Subscription fed by the test.
type fakeSub struct {
	ch     chan contracts.Frame
	closed bool
	mu     sync.Mutex
}

func (s *fakeSub) Frames() <-chan contracts.Frame { return s.ch }
func (s *fakeSub) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
	}
	return nil
}

// fakeBroker implements the parts of contracts.Broker baud detection uses.
// The embedded interface is nil: other methods panic if called.
type fakeBroker struct {
	contracts.Broker
	mu         sync.Mutex
	sub        *fakeSub
	attachErr  error
	lockErr    error
	applyErr   error
	sendErr    error
	applied    []contracts.SerialSettings
	sent       [][]byte
	locks      int
	heartbeats int
	releases   int
	applyCtxOK []bool // whether the ApplySettings context was live
	// onApply, when set, simulates the device answering at a rate.
	onApply func(s contracts.SerialSettings)
}

func (b *fakeBroker) Attach(ctx context.Context, id string, p contracts.Principal, from uint64, interactive bool) (contracts.Subscription, error) {
	if b.attachErr != nil {
		return nil, b.attachErr
	}
	if interactive || from != 0 {
		panic("baud detection must attach non-interactively at the live tail")
	}
	return b.sub, nil
}

func (b *fakeBroker) ApplySettings(ctx context.Context, id string, s contracts.SerialSettings, p contracts.Principal) error {
	b.mu.Lock()
	b.applied = append(b.applied, s)
	b.applyCtxOK = append(b.applyCtxOK, ctx.Err() == nil)
	b.mu.Unlock()
	if b.applyErr != nil {
		return b.applyErr
	}
	if b.onApply != nil {
		b.onApply(s)
	}
	return nil
}

func (b *fakeBroker) Send(ctx context.Context, id string, req contracts.TXRequest) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sent = append(b.sent, req.Data)
	return b.sendErr
}

func (b *fakeBroker) AcquireConfigLock(ctx context.Context, id string, p contracts.Principal, ttl time.Duration) (contracts.Lease, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.lockErr != nil {
		return contracts.Lease{}, b.lockErr
	}
	b.locks++
	return contracts.Lease{Holder: p.ClientID}, nil
}

func (b *fakeBroker) HeartbeatConfigLock(ctx context.Context, id string, p contracts.Principal) (contracts.Lease, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.heartbeats++
	return contracts.Lease{}, nil
}

func (b *fakeBroker) ReleaseConfigLock(ctx context.Context, id string, p contracts.Principal) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.releases++
	return nil
}

func newFakeBroker() *fakeBroker {
	return &fakeBroker{sub: &fakeSub{ch: make(chan contracts.Frame, 64)}}
}

func TestBrokerPort(t *testing.T) {
	b := newFakeBroker()
	ctx, cancel := context.WithCancel(context.Background())
	p := contracts.Principal{Name: "anonymous", Source: contracts.SourceREST, ClientID: "c1"}
	bp, err := NewBrokerPort(ctx, b, "s1", p)
	if err != nil {
		t.Fatal(err)
	}
	// Stale frames are drained on ApplySettings.
	b.sub.ch <- contracts.Frame{Dir: contracts.DirRX, Data: []byte("stale")}
	if err := bp.ApplySettings(orig); err != nil {
		t.Fatal(err)
	}
	if got := bp.Read(ctx, 10*time.Millisecond); len(got) != 0 {
		t.Fatalf("stale data read: %q", got)
	}
	b.sub.ch <- contracts.Frame{Dir: contracts.DirRX, Data: []byte("hel")}
	b.sub.ch <- contracts.Frame{Dir: contracts.DirTX, Data: []byte("ignored")}
	b.sub.ch <- contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvGap}}
	b.sub.ch <- contracts.Frame{Dir: contracts.DirRX, Data: []byte("lo")}
	if got := bp.Read(ctx, 20*time.Millisecond); string(got) != "hello" {
		t.Fatalf("read = %q", got)
	}
	// Bounded to 64 KiB.
	bp.max = 4
	b.sub.ch <- contracts.Frame{Dir: contracts.DirRX, Data: []byte("abcdef")}
	b.sub.ch <- contracts.Frame{Dir: contracts.DirRX, Data: []byte("gh")}
	if got := bp.Read(ctx, 20*time.Millisecond); string(got) != "abcd" {
		t.Fatalf("bounded read = %q", got)
	}
	if err := bp.SendCR(); err != nil || string(b.sent[0]) != "\r" {
		t.Fatalf("SendCR = %v %q", err, b.sent)
	}
	// After cancellation, Read returns immediately and ApplySettings still runs.
	cancel()
	start := time.Now()
	bp.Read(ctx, time.Hour)
	if time.Since(start) > time.Second {
		t.Fatal("Read ignored cancellation")
	}
	if err := bp.ApplySettings(orig); err != nil || !b.applyCtxOK[len(b.applyCtxOK)-1] {
		t.Fatalf("restore after cancel: %v %v", err, b.applyCtxOK)
	}
	if err := bp.Close(); err != nil || !b.sub.closed {
		t.Fatal("close")
	}
	bp.Close()
	// Closed channel ends Read and drain.
	close(b.sub.ch)
	if got := bp.Read(context.Background(), time.Hour); got != nil {
		t.Fatalf("closed read = %q", got)
	}
	bp.drain()

	b2 := newFakeBroker()
	b2.attachErr = errors.New("no session")
	if _, err := NewBrokerPort(context.Background(), b2, "s1", p); err == nil {
		t.Fatal("attach error swallowed")
	}
}

func TestBrokerOpener(t *testing.T) {
	b := newFakeBroker()
	resolve := func(ctx context.Context, target string) (string, contracts.SerialSettings, error) {
		if target == "missing" {
			return "", contracts.SerialSettings{}, contracts.Errf(contracts.ErrNotFound, "no adapter")
		}
		return "sess-" + target, orig, nil
	}
	o := BrokerOpener{Broker: b, Resolve: resolve, LockTTL: 30 * time.Millisecond}
	p := contracts.Principal{ClientID: "c1"}
	port, cur, release, err := o.Open(context.Background(), "a1", p)
	if err != nil || cur != orig || port == nil {
		t.Fatalf("open = %v %+v", err, cur)
	}
	time.Sleep(60 * time.Millisecond) // a few heartbeats
	release()
	release() // idempotent
	b.mu.Lock()
	hb, locks, rel := b.heartbeats, b.locks, b.releases
	b.mu.Unlock()
	if locks != 1 || rel != 1 || hb == 0 || !b.sub.closed {
		t.Fatalf("locks=%d releases=%d heartbeats=%d", locks, rel, hb)
	}
	if _, _, _, err := o.Open(context.Background(), "missing", p); err == nil {
		t.Fatal("resolve error swallowed")
	}
	b.lockErr = contracts.Errf(contracts.ErrLocked, "held")
	if _, _, _, err := o.Open(context.Background(), "a1", p); err == nil {
		t.Fatal("lock error swallowed")
	}
	b.lockErr = nil
	b.attachErr = errors.New("gone")
	if _, _, _, err := o.Open(context.Background(), "a1", p); err == nil {
		t.Fatal("attach error swallowed")
	}
	if b.releases != 2 {
		t.Fatalf("lock not released after attach failure: %d", b.releases)
	}
	// Default TTL.
	b.attachErr = nil
	o.LockTTL = 0
	_, _, release, err = o.Open(context.Background(), "a1", p)
	if err != nil {
		t.Fatal(err)
	}
	release()
}
