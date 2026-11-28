package clock

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func TestRealClock(t *testing.T) {
	c := Or(nil)
	if _, ok := c.(Real); !ok {
		t.Fatal("Or(nil) should be Real")
	}
	if c.Now().Location() != time.UTC {
		t.Fatal("Real.Now must be UTC")
	}
	tm := c.NewTimer(time.Millisecond)
	<-tm.C()
	if tm.Reset(time.Hour) {
		t.Fatal("reset of fired timer should report inactive")
	}
	if !tm.Stop() {
		t.Fatal("stop of armed timer should be true")
	}
	done := make(chan struct{})
	c.AfterFunc(time.Millisecond, func() { close(done) })
	<-done
	f := NewFake(t0)
	if Or(f) != Clock(f) {
		t.Fatal("Or should pass through non-nil")
	}
}

func TestFakeTimerOrderAndStop(t *testing.T) {
	f := NewFake(t0)
	a := f.NewTimer(2 * time.Second)
	b := f.NewTimer(time.Second)
	var fired atomic.Int32
	f.AfterFunc(3*time.Second, func() { fired.Add(1) })
	c := f.NewTimer(10 * time.Second)
	if f.Timers() != 4 {
		t.Fatalf("timers=%d", f.Timers())
	}
	if !c.Stop() || c.Stop() {
		t.Fatal("stop semantics")
	}
	f.Advance(2500 * time.Millisecond)
	select {
	case v := <-b.C():
		if !v.Equal(t0.Add(time.Second)) {
			t.Fatalf("b fired at %v", v)
		}
	default:
		t.Fatal("b not fired")
	}
	select {
	case <-a.C():
	default:
		t.Fatal("a not fired")
	}
	if fired.Load() != 0 {
		t.Fatal("func fired early")
	}
	f.Advance(time.Second)
	if fired.Load() != 1 {
		t.Fatal("func not fired")
	}
	if !f.Now().Equal(t0.Add(3500 * time.Millisecond)) {
		t.Fatalf("now=%v", f.Now())
	}
	f.Set(t0.Add(time.Hour))
	if !f.Now().Equal(t0.Add(time.Hour)) {
		t.Fatal("set")
	}
}

func TestFakeResetAndZero(t *testing.T) {
	f := NewFake(t0)
	tm := f.NewTimer(time.Second)
	if !tm.Reset(5 * time.Second) {
		t.Fatal("reset active")
	}
	f.Advance(time.Second)
	select {
	case <-tm.C():
		t.Fatal("fired too early")
	default:
	}
	f.Advance(4 * time.Second)
	<-tm.C()
	z := f.NewTimer(0)
	<-z.C()
	if tm.Reset(0) {
		t.Fatal("reset inactive returned true")
	}
	<-tm.C()
}

func TestBlockUntil(t *testing.T) {
	f := NewFake(t0)
	go func() {
		time.Sleep(5 * time.Millisecond)
		f.NewTimer(time.Second)
	}()
	if err := f.BlockUntil(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.BlockUntil(ctx, 5); err == nil {
		t.Fatal("expected ctx error")
	}
}

func TestSleep(t *testing.T) {
	f := NewFake(t0)
	errc := make(chan error, 1)
	go func() { errc <- Sleep(context.Background(), f, time.Minute) }()
	_ = f.BlockUntil(context.Background(), 1)
	f.Advance(time.Minute)
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if err := Sleep(context.Background(), f, 0); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Sleep(ctx, f, time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestWithTimeout(t *testing.T) {
	f := NewFake(t0)
	ctx, cancel := WithTimeout(context.Background(), f, time.Second)
	defer cancel()
	if ctx.Err() != nil {
		t.Fatal("early")
	}
	f.Advance(time.Second)
	<-ctx.Done()
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("err=%v", ctx.Err())
	}
	ctx2, cancel2 := WithTimeout(context.Background(), f, 0)
	cancel2()
	if !errors.Is(ctx2.Err(), context.Canceled) {
		t.Fatal(ctx2.Err())
	}
	ctx3, cancel3 := WithTimeout(context.Background(), f, time.Hour)
	cancel3()
	if !errors.Is(ctx3.Err(), context.Canceled) {
		t.Fatal(ctx3.Err())
	}
	if f.Timers() != 0 {
		t.Fatal("cancel should stop timer")
	}
}
