package obs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestParseLevel(t *testing.T) {
	for _, s := range []string{"", "info", "DEBUG", "warn", "warning", "error"} {
		if _, err := ParseLevel(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	if _, err := ParseLevel("loud"); err == nil {
		t.Error("expected error")
	}
}

func TestNewLoggerJSON(t *testing.T) {
	var buf bytes.Buffer
	l, err := NewLogger(&buf, "test", "warn")
	if err != nil {
		t.Fatal(err)
	}
	l.Info("hidden")
	l.Warn("shown", "k", 1)
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("not one JSON line: %q", buf.String())
	}
	if m["msg"] != "shown" || m["component"] != "test" || m["version"] != Version {
		t.Fatalf("unexpected record %v", m)
	}
	if _, err := NewLogger(&buf, "test", "loud"); err == nil {
		t.Fatal("expected error")
	}
}

func TestHealth(t *testing.T) {
	h := NewHealth("agent", 50*time.Millisecond)
	_ = h.Register("db", func(context.Context) error { return nil })
	rep := h.Report(context.Background())
	if rep.Status != StatusOK || rep.Component != "agent" || rep.Checks["db"] != StatusOK {
		t.Fatalf("%+v", rep)
	}
	_ = h.Register("disk", func(context.Context) error { return Degraded(errors.New("low space")) })
	if rep := h.Report(context.Background()); rep.Status != StatusDegraded || rep.Checks["disk"] != "degraded: low space" {
		t.Fatalf("%+v", rep)
	}
	_ = h.Register("slow", func(ctx context.Context) error { <-ctx.Done(); return nil })
	_ = h.Register("panic", func(context.Context) error { panic("x") })
	rep = h.Report(context.Background())
	if rep.Status != StatusFailing || rep.Checks["slow"] != "failing: check timed out" || rep.Checks["panic"] != "failing: check panicked" {
		t.Fatalf("%+v", rep)
	}

	rec := httptest.NewRecorder()
	h.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("code %d", rec.Code)
	}
	var got contracts.Health
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Status != StatusFailing {
		t.Fatalf("%v %+v", err, got)
	}
	h.Unregister("slow")
	h.Unregister("panic")
	rec = httptest.NewRecorder()
	h.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/health", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("code %d", rec.Code)
	}
}

func TestHealthBounded(t *testing.T) {
	h := NewHealth("x", 0)
	for i := range MaxHealthChecks {
		if err := h.Register(fmt.Sprint("c", i), func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.Register("overflow", nil); err == nil {
		t.Fatal("expected limit error")
	}
	if err := h.Register("c0", func(context.Context) error { return nil }); err != nil {
		t.Fatal("replacing must be allowed when full")
	}
}

func TestSemaphore(t *testing.T) {
	s := NewSemaphore("workflows", 2)
	if s.TryAcquire() != nil || s.TryAcquire() != nil {
		t.Fatal("acquire failed")
	}
	err := s.TryAcquire()
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrResourceLimit {
		t.Fatalf("got %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := s.Acquire(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	s.Release()
	if s.InUse() != 1 || s.Cap() != 2 {
		t.Fatal("bad counts")
	}
	if err := s.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.Release()
	s.Release()
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic")
		}
	}()
	s.Release()
}

func TestShutdownHelpers(t *testing.T) {
	ctx, stop := ShutdownContext(context.Background())
	stop()
	<-ctx.Done()
	if err := Shutdown(time.Second, func(ctx context.Context) error {
		if _, ok := ctx.Deadline(); !ok {
			return errors.New("no deadline")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
