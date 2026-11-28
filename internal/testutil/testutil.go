// Package testutil holds load-tolerant helpers for tests: waits derived from
// the test binary's -timeout instead of fixed wall-clock budgets, and
// condition polling instead of sleeps.
//
// Under `go test -race ./...` many packages run in parallel on a loaded
// machine, so a step that takes 50 ms alone may take seconds. Tests should
// bound waits with Timeout(t) (which honours -timeout) and wait for an
// observable condition with Eventually rather than sleeping.
package testutil

import (
	"context"
	"testing"
	"time"
)

// TB is the subset of testing.TB used here (lets the helpers be tested).
type TB interface {
	Helper()
	Fatalf(format string, args ...any)
	Cleanup(func())
}

// deadliner is implemented by *testing.T.
type deadliner interface {
	Deadline() (time.Time, bool)
}

// Defaults.
const (
	// DefaultTimeout applies when the test has no deadline (-timeout 0).
	DefaultTimeout = 2 * time.Minute
	// MinTimeout is the floor for any wait, even close to the deadline.
	MinTimeout = 5 * time.Second
	// margin is left before the -timeout deadline so a failing wait reports
	// a readable failure instead of the test binary's panic dump.
	margin = 10 * time.Second
)

var now = time.Now // test seam

// Timeout returns a generous wait budget: the time left until the test
// binary's -timeout deadline minus a margin, capped at DefaultTimeout, and
// at least MinTimeout.
func Timeout(t TB) time.Duration {
	d := DefaultTimeout
	if dl, ok := t.(deadliner); ok {
		if when, ok := dl.Deadline(); ok {
			if left := when.Sub(now()) - margin; left < d {
				d = left
			}
		}
	}
	if d < MinTimeout {
		d = MinTimeout
	}
	return d
}

// Context returns a context cancelled after Timeout(t) or at test cleanup.
func Context(t TB) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), Timeout(t))
	t.Cleanup(cancel)
	return ctx
}

// Poll is the interval between Eventually checks.
const Poll = 5 * time.Millisecond

// Eventually polls cond until it returns true, failing the test after
// Timeout(t).
func Eventually(t TB, what string, cond func() bool) {
	t.Helper()
	deadline := now().Add(Timeout(t))
	for {
		if cond() {
			return
		}
		if now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
			return
		}
		time.Sleep(Poll)
	}
}

// Recv waits for a value on ch, failing the test after Timeout(t).
func Recv[T any](t TB, what string, ch <-chan T) T {
	t.Helper()
	timer := time.NewTimer(Timeout(t))
	defer timer.Stop()
	select {
	case v := <-ch:
		return v
	case <-timer.C:
		t.Fatalf("timeout waiting for %s", what)
		var zero T
		return zero
	}
}

var _ TB = (*testing.T)(nil)
