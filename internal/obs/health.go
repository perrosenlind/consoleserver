package obs

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Health status values (contracts.Health.Status).
const (
	StatusOK       = "ok"
	StatusDegraded = "degraded"
	StatusFailing  = "failing"
)

// CheckFunc reports the health of one subsystem. nil means ok; an error
// wrapped with Degraded means degraded; any other error means failing.
type CheckFunc func(ctx context.Context) error

type degradedError struct{ err error }

func (d degradedError) Error() string { return d.err.Error() }
func (d degradedError) Unwrap() error { return d.err }

// Degraded marks err as a degraded (not failing) condition.
func Degraded(err error) error {
	if err == nil {
		return nil
	}
	return degradedError{err}
}

// IsDegraded reports whether err was produced by Degraded.
func IsDegraded(err error) bool {
	var d degradedError
	return errors.As(err, &d)
}

// MaxHealthChecks bounds the number of registered checks.
const MaxHealthChecks = 64

// Health is a registry of named health checks for one component.
type Health struct {
	component string
	timeout   time.Duration

	mu     sync.RWMutex
	checks map[string]*check
}

// check is a registered check; running guards against piling up goroutines
// behind a check that ignores its context.
type check struct {
	fn      CheckFunc
	running atomic.Bool
}

// NewHealth creates a registry. Each check run is bounded by timeout
// (default 2s when <= 0).
func NewHealth(component string, timeout time.Duration) *Health {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return &Health{component: component, timeout: timeout, checks: map[string]*check{}}
}

// Register adds or replaces a named check. It returns a resource_limit error
// when the registry already holds MaxHealthChecks checks.
func (h *Health) Register(name string, fn CheckFunc) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.checks[name]; !ok && len(h.checks) >= MaxHealthChecks {
		return contracts.Errf(contracts.ErrResourceLimit, "too many health checks")
	}
	h.checks[name] = &check{fn: fn}
	return nil
}

// Unregister removes a check.
func (h *Health) Unregister(name string) {
	h.mu.Lock()
	delete(h.checks, name)
	h.mu.Unlock()
}

// Report runs all checks concurrently and aggregates them. The overall status
// is the worst individual status.
func (h *Health) Report(ctx context.Context) contracts.Health {
	h.mu.RLock()
	names := make([]string, 0, len(h.checks))
	for n := range h.checks {
		names = append(names, n)
	}
	sort.Strings(names)
	fns := make([]*check, len(names))
	for i, n := range names {
		fns[i] = h.checks[n]
	}
	h.mu.RUnlock()

	results := make([]string, len(names))
	rank := make([]int, len(names))
	var wg sync.WaitGroup
	for i := range fns {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, h.timeout)
			defer cancel()
			err := runCheck(cctx, fns[i])
			switch {
			case err == nil:
				results[i] = StatusOK
			case IsDegraded(err):
				results[i], rank[i] = StatusDegraded+": "+err.Error(), 1
			default:
				results[i], rank[i] = StatusFailing+": "+err.Error(), 2
			}
		}(i)
	}
	wg.Wait()

	out := contracts.Health{
		Component: h.component,
		Version:   Version,
		Uptime:    contracts.Duration(Uptime().Truncate(time.Second)),
	}
	worst := 0
	if len(names) > 0 {
		out.Checks = make(map[string]string, len(names))
	}
	for i, n := range names {
		out.Checks[n] = results[i]
		worst = max(worst, rank[i])
	}
	out.Status = [...]string{StatusOK, StatusDegraded, StatusFailing}[worst]
	return out
}

// runCheck runs c, converting panics and timeouts into errors. A check that
// ignores ctx keeps running in its goroutine but no longer delays the report;
// while it is still running, further runs report a timeout without starting
// another goroutine, so at most one goroutine per check exists.
func runCheck(ctx context.Context, c *check) error {
	if !c.running.CompareAndSwap(false, true) {
		return errors.New("check timed out")
	}
	done := make(chan error, 1)
	go func() {
		defer c.running.Store(false)
		defer func() {
			if r := recover(); r != nil {
				done <- errors.New("check panicked")
			}
		}()
		done <- c.fn(ctx)
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return errors.New("check timed out")
	}
}

// Handler serves the health report as JSON. The status code is 200 for
// ok/degraded and 503 for failing.
func (h *Health) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			WriteError(w, http.StatusMethodNotAllowed, contracts.Errf(contracts.ErrInvalid, "method not allowed"))
			return
		}
		rep := h.Report(r.Context())
		code := http.StatusOK
		if rep.Status == StatusFailing {
			code = http.StatusServiceUnavailable
		}
		WriteJSON(w, code, rep)
	})
}

// WriteJSON writes v as a JSON response with the given status code.
func WriteJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError writes the uniform error envelope {"error": e}.
func WriteError(w http.ResponseWriter, code int, e *contracts.Error) {
	WriteJSON(w, code, struct {
		Error *contracts.Error `json:"error"`
	}{e})
}
