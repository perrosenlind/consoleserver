package obs

import (
	"context"
	"errors"
	"log/slog"
	"runtime"
	"testing"
	"time"
)

func TestSetupLogger(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	l := SetupLogger("test", "debug")
	if slog.Default() != l || !l.Enabled(t.Context(), slog.LevelDebug) {
		t.Fatal("logger not installed at debug")
	}
	l = SetupLogger("test", "bogus") // falls back to info
	if l.Enabled(t.Context(), slog.LevelDebug) || !l.Enabled(t.Context(), slog.LevelInfo) {
		t.Fatal("fallback level not info")
	}
}

func TestDegradedWrapping(t *testing.T) {
	if Degraded(nil) != nil {
		t.Fatal("Degraded(nil) must be nil")
	}
	base := errors.New("low")
	err := Degraded(base)
	if !errors.Is(err, base) || !IsDegraded(err) || IsDegraded(base) {
		t.Fatal("wrapping")
	}
}

func TestHungCheckBoundedGoroutines(t *testing.T) {
	release := make(chan struct{})
	h := NewHealth("x", 5*time.Millisecond)
	_ = h.Register("hung", func(context.Context) error { <-release; return nil }) // ignores ctx
	_ = h.Report(context.Background())
	before := runtime.NumGoroutine()
	for range 50 {
		if rep := h.Report(context.Background()); rep.Checks["hung"] != "failing: check timed out" {
			t.Fatalf("%+v", rep)
		}
	}
	if after := runtime.NumGoroutine(); after > before+2 {
		t.Fatalf("goroutines grew from %d to %d", before, after)
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if h.Report(context.Background()).Status == StatusOK {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("check did not recover after it returned")
}

func TestSemaphoreMinimum(t *testing.T) {
	s := NewSemaphore("x", 0)
	if s.Cap() != 1 {
		t.Fatal(s.Cap())
	}
	if Uptime() <= 0 {
		t.Fatal("uptime")
	}
}
