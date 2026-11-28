package obs

import (
	"context"
	"fmt"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Semaphore bounds concurrent use of a named resource (workflows, scripts,
// plugin instances, ...).
type Semaphore struct {
	name  string
	slots chan struct{}
}

// NewSemaphore creates a semaphore with n slots (n < 1 is treated as 1).
func NewSemaphore(name string, n int) *Semaphore {
	if n < 1 {
		n = 1
	}
	return &Semaphore{name: name, slots: make(chan struct{}, n)}
}

func (s *Semaphore) limitErr() *contracts.Error {
	e := contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("%s: limit of %d reached", s.name, cap(s.slots)))
	e.Details = map[string]any{"resource": s.name, "limit": cap(s.slots)}
	return e
}

// TryAcquire takes a slot without waiting. It returns a *contracts.Error with
// code resource_limit when no slot is free.
func (s *Semaphore) TryAcquire() error {
	select {
	case s.slots <- struct{}{}:
		return nil
	default:
		return s.limitErr()
	}
}

// Acquire waits for a slot until ctx is done.
func (s *Semaphore) Acquire(ctx context.Context) error {
	select {
	case s.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Release frees a slot. Releasing more slots than were acquired panics.
func (s *Semaphore) Release() {
	select {
	case <-s.slots:
	default:
		panic("obs: semaphore " + s.name + " released without acquire")
	}
}

// InUse returns the number of taken slots.
func (s *Semaphore) InUse() int { return len(s.slots) }

// Cap returns the total number of slots.
func (s *Semaphore) Cap() int { return cap(s.slots) }
