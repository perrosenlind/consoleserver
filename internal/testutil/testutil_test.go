package testutil

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

type fakeTB struct {
	dl       time.Time
	hasDL    bool
	failed   string
	cleanups []func()
}

func (f *fakeTB) Helper()                        {}
func (f *fakeTB) Fatalf(format string, a ...any) { f.failed = fmt.Sprintf(format, a...) }
func (f *fakeTB) Cleanup(fn func())              { f.cleanups = append(f.cleanups, fn) }
func (f *fakeTB) Deadline() (time.Time, bool)    { return f.dl, f.hasDL }

func TestTimeout(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now = func() time.Time { return base }
	defer func() { now = time.Now }()
	cases := []struct {
		name string
		tb   TB
		want time.Duration
	}{
		{"no deadline", &fakeTB{}, DefaultTimeout},
		{"no deadliner", &struct{ TB }{&fakeTB{}}, DefaultTimeout},
		{"far deadline capped", &fakeTB{dl: base.Add(time.Hour), hasDL: true}, DefaultTimeout},
		{"near deadline", &fakeTB{dl: base.Add(40 * time.Second), hasDL: true}, 30 * time.Second},
		{"past deadline floored", &fakeTB{dl: base.Add(time.Second), hasDL: true}, MinTimeout},
	}
	for _, c := range cases {
		if got := Timeout(c.tb); got != c.want {
			t.Errorf("%s: %v want %v", c.name, got, c.want)
		}
	}
	if Timeout(t) < MinTimeout {
		t.Fatal("real test")
	}
}

func TestContext(t *testing.T) {
	f := &fakeTB{}
	ctx := Context(f)
	if _, ok := ctx.Deadline(); !ok || len(f.cleanups) != 1 {
		t.Fatal("deadline/cleanup")
	}
	f.cleanups[0]()
	if ctx.Err() == nil {
		t.Fatal("cleanup must cancel")
	}
}

func TestEventually(t *testing.T) {
	var n atomic.Int32
	Eventually(t, "counter", func() bool { return n.Add(1) >= 3 })
	if n.Load() != 3 {
		t.Fatal(n.Load())
	}
	// Timeout path with a fake clock that jumps past the deadline.
	base := time.Now()
	calls := 0
	now = func() time.Time {
		calls++
		if calls > 1 {
			return base.Add(time.Hour)
		}
		return base
	}
	defer func() { now = time.Now }()
	f := &fakeTB{}
	Eventually(f, "never", func() bool { return false })
	if f.failed != "timeout waiting for never" {
		t.Fatal(f.failed)
	}
}

func TestRecv(t *testing.T) {
	ch := make(chan int, 1)
	ch <- 7
	if Recv(t, "value", ch) != 7 {
		t.Fatal("recv")
	}
	f := &fakeTB{dl: time.Now(), hasDL: true}
	// MinTimeout floor applies: use a closed-over short wait by giving
	// a deadline in the past; the wait is MinTimeout, so feed a value late.
	go func() { time.Sleep(10 * time.Millisecond); ch <- 9 }()
	if Recv(f, "late", ch) != 9 || f.failed != "" {
		t.Fatal("late value", f.failed)
	}
}

func TestRecvTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("waits MinTimeout")
	}
	f := &fakeTB{dl: time.Now(), hasDL: true}
	if v := Recv(f, "nothing", make(chan int)); v != 0 || f.failed == "" {
		t.Fatal(v, f.failed)
	}
}
