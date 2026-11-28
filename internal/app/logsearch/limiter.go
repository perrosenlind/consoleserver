package logsearch

import (
	"context"
	"sync"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Limiter admits at most one search per client and Global searches in
// total. It never queues: a busy client or a full system gets
// resource_limit immediately. Its client map holds at most Global entries.
type Limiter struct {
	global chan struct{}
	mu     sync.Mutex
	active map[string]struct{}
}

// DefaultGlobalSearches is the global concurrency of the Pi 3 profile.
const DefaultGlobalSearches = 2

// NewLimiter returns a Limiter (global <= 0: DefaultGlobalSearches).
func NewLimiter(global int) *Limiter {
	if global <= 0 {
		global = DefaultGlobalSearches
	}
	return &Limiter{global: make(chan struct{}, global), active: map[string]struct{}{}}
}

// Acquire reserves a slot for client. The returned release must be called
// exactly once.
func (l *Limiter) Acquire(client string) (release func(), err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, busy := l.active[client]; busy {
		return nil, &contracts.Error{Code: contracts.ErrResourceLimit,
			Message: "a search is already running for this client", Details: map[string]any{"reason": "client_busy"}}
	}
	select {
	case l.global <- struct{}{}:
	default:
		return nil, &contracts.Error{Code: contracts.ErrResourceLimit,
			Message: "too many searches running", Details: map[string]any{"reason": "global_limit"}}
	}
	l.active[client] = struct{}{}
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			delete(l.active, client)
			l.mu.Unlock()
			<-l.global
		})
	}, nil
}

var defaultLimiterMu sync.Mutex

func (s *Searcher) limiter() *Limiter {
	defaultLimiterMu.Lock()
	defer defaultLimiterMu.Unlock()
	if s.Limiter == nil {
		s.Limiter = NewLimiter(0)
	}
	return s.Limiter
}

// Run applies the Limiter for client (e.g. the X-CSD-Client-Id, or the MCP
// session id) and runs the search. Use it from every entry point.
func (s *Searcher) Run(ctx context.Context, client string, q Query) (Result, error) {
	release, err := s.limiter().Acquire(client)
	if err != nil {
		return Result{Hits: []Hit{}}, err
	}
	defer release()
	return s.Search(ctx, q)
}
