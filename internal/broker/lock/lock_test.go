package lock

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }
func newClock() *clock               { return &clock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)} }
func pr(id string) contracts.Principal {
	return contracts.Principal{Name: "anonymous", ClientID: id, Source: contracts.SourceWeb}
}

func code(err error) contracts.ErrorCode {
	var e *contracts.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func setup() (*Lock, *clock, *[]Event) {
	c := newClock()
	var evs []Event
	l := New(Options{Now: c.Now, OnEvent: func(e Event) { evs = append(evs, e) }})
	return l, c, &evs
}

func TestAcquireConflictRelease(t *testing.T) {
	l, _, evs := setup()
	le, err := l.Acquire(pr("a"), 0)
	if err != nil || le.Holder != "a" || time.Duration(le.TTL) != DefaultTTL {
		t.Fatalf("acquire %+v %v", le, err)
	}
	if _, err := l.Acquire(pr("b"), 0); code(err) != contracts.ErrLocked {
		t.Fatalf("want locked got %v", err)
	}
	if err := l.Check(pr("a")); err != nil {
		t.Fatal(err)
	}
	if err := l.Check(pr("b")); code(err) != contracts.ErrLocked {
		t.Fatal("b should not pass check")
	}
	if err := l.Release(pr("b")); code(err) != contracts.ErrLocked {
		t.Fatal("non-holder released")
	}
	if err := l.Release(pr("a")); err != nil {
		t.Fatal(err)
	}
	if l.Current() != nil {
		t.Fatal("still held")
	}
	if len(*evs) != 2 || (*evs)[0].Kind != Acquired || (*evs)[1].Kind != Released {
		t.Fatalf("events %+v", *evs)
	}
}

func TestExpiryAndHeartbeat(t *testing.T) {
	l, c, evs := setup()
	l.Acquire(pr("a"), 10*time.Second)
	c.Add(8 * time.Second)
	if _, err := l.Heartbeat(pr("a")); err != nil {
		t.Fatal(err)
	}
	c.Add(8 * time.Second) // 16s total, but heartbeat extended to 18s
	l.Sweep()
	if l.Current() == nil {
		t.Fatal("expired despite heartbeat")
	}
	if _, err := l.Heartbeat(pr("b")); code(err) != contracts.ErrLocked {
		t.Fatal("foreign heartbeat accepted")
	}
	c.Add(3 * time.Second)
	l.Sweep()
	if l.Current() != nil {
		t.Fatal("not expired")
	}
	last := (*evs)[len(*evs)-1]
	if last.Kind != Expired || last.Prev.Holder != "a" {
		t.Fatalf("want expired event, got %+v", last)
	}
	if _, err := l.Heartbeat(pr("a")); code(err) != contracts.ErrConflict {
		t.Fatal("heartbeat after expiry should fail")
	}
	// Someone else can now acquire (crashed client recovery).
	if _, err := l.Acquire(pr("b"), 0); err != nil {
		t.Fatal(err)
	}
}

func TestLazyExpiryOnCheck(t *testing.T) {
	l, c, _ := setup()
	l.Acquire(pr("a"), time.Second)
	c.Add(2 * time.Second)
	if _, err := l.Acquire(pr("b"), 0); err != nil {
		t.Fatalf("expired lease blocked acquire: %v", err)
	}
}

func TestForceOps(t *testing.T) {
	l, _, evs := setup()
	l.Acquire(pr("a"), 0)
	le, err := l.ForceTakeover(pr("b"), 5*time.Second)
	if err != nil || le.Holder != "b" {
		t.Fatal(err)
	}
	if err := l.Check(pr("a")); err == nil {
		t.Fatal("old holder still valid")
	}
	if err := l.ForceRelease(pr("c")); err != nil {
		t.Fatal(err)
	}
	if l.Current() != nil {
		t.Fatal("held after force release")
	}
	kinds := []Kind{}
	for _, e := range *evs {
		kinds = append(kinds, e.Kind)
	}
	want := []Kind{Acquired, ForceTakeover, ForceReleased}
	for i := range want {
		if kinds[i] != want[i] {
			t.Fatalf("events %v", kinds)
		}
	}
	if (*evs)[1].Prev.Holder != "a" || (*evs)[2].By.ClientID != "c" {
		t.Fatal("audit info missing")
	}
}

func TestReleaseHolderAndRenew(t *testing.T) {
	l, _, evs := setup()
	l.Acquire(pr("a"), 0)
	if l.ReleaseHolder("b", "detach") {
		t.Fatal("released for non-holder")
	}
	le, _ := l.Acquire(pr("a"), 20*time.Second)
	if time.Duration(le.TTL) != 20*time.Second {
		t.Fatal("renew ttl")
	}
	if !l.ReleaseHolder("a", "detach") {
		t.Fatal("not released")
	}
	if (*evs)[len(*evs)-1].Kind != AutoReleased {
		t.Fatal("no auto release event")
	}
}

func TestHolderFallbackAndMaxTTL(t *testing.T) {
	l, _, _ := setup()
	le, err := l.Acquire(contracts.Principal{Name: "rest-user", Source: contracts.SourceREST}, time.Hour)
	if err != nil || le.Holder != "rest-user" {
		t.Fatal(err)
	}
	if time.Duration(le.TTL) != 10*DefaultTTL {
		t.Fatalf("ttl not capped: %v", le.TTL)
	}
	if _, err := l.Acquire(contracts.Principal{}, 0); code(err) != contracts.ErrInvalid {
		t.Fatal("empty principal accepted")
	}
}
