package obs

import (
	"errors"
	"log/slog"
	"testing"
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

func TestSemaphoreMinimum(t *testing.T) {
	s := NewSemaphore("x", 0)
	if s.Cap() != 1 {
		t.Fatal(s.Cap())
	}
	if Uptime() <= 0 {
		t.Fatal("uptime")
	}
}
