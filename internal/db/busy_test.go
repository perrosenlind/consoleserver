package db

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRetryBusy(t *testing.T) {
	ctx := context.Background()
	n := 0
	err := retryBusy(ctx, time.Second, func() error {
		n++
		if n < 3 {
			return errors.New("database is locked (5) (SQLITE_BUSY)")
		}
		return nil
	})
	if err != nil || n != 3 {
		t.Fatalf("err=%v n=%d", err, n)
	}
	other := errors.New("boom")
	if err := retryBusy(ctx, time.Second, func() error { return other }); err != other {
		t.Fatal(err)
	}
	start := time.Now()
	if err := retryBusy(ctx, 30*time.Millisecond, func() error { return errors.New("SQLITE_BUSY") }); err == nil || time.Since(start) > time.Second {
		t.Fatal("expected busy error after budget")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := retryBusy(cctx, time.Second, func() error { return errors.New("SQLITE_LOCKED") }); err == nil {
		t.Fatal("expected error on cancelled ctx")
	}
	if isBusy(nil) {
		t.Fatal("nil busy")
	}
}
