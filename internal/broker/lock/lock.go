// Package lock implements the per-session configuration lock lease of
// ADR-003: acquire / heartbeat / release / force-release / force-takeover,
// TTL expiry (lazy on every check plus an explicit Sweep driven by the
// session manager) and release on clean detach of the holder.
package lock

import (
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// DefaultTTL is the default lease TTL.
const DefaultTTL = 30 * time.Second

// Kind is what happened to the lock.
type Kind string

const (
	Acquired      Kind = "acquired"
	Renewed       Kind = "renewed" // re-acquire by the current holder (heartbeats are not events)
	Released      Kind = "released"
	Expired       Kind = "expired"
	ForceReleased Kind = "force_released"
	ForceTakeover Kind = "force_takeover"
	AutoReleased  Kind = "auto_released" // holder's last attachment detached cleanly
)

// Event describes one lock state change. Lease is the lease after the change
// (nil when free); Prev the lease before (nil when it was free).
type Event struct {
	Kind   Kind
	At     time.Time
	By     contracts.Principal
	Lease  *contracts.Lease
	Prev   *contracts.Lease
	Reason string
}

// Options configures a Lock.
type Options struct {
	DefaultTTL time.Duration    // 0 = DefaultTTL
	MaxTTL     time.Duration    // 0 = 10 × DefaultTTL
	Now        func() time.Time // 0 = contracts.Now
	// OnEvent is invoked synchronously, in order, while the lock's mutex is
	// held. It must not block and must not call back into the Lock.
	OnEvent func(Event)
}

// Lock is one session's configuration lock. Safe for concurrent use.
type Lock struct {
	mu    sync.Mutex
	opts  Options
	lease *contracts.Lease
}

// New returns a free lock.
func New(o Options) *Lock {
	if o.DefaultTTL <= 0 {
		o.DefaultTTL = DefaultTTL
	}
	if o.MaxTTL <= 0 {
		o.MaxTTL = 10 * o.DefaultTTL
	}
	if o.Now == nil {
		o.Now = contracts.Now
	}
	return &Lock{opts: o}
}

// HolderID is the identity a principal holds the lock under: its ClientID,
// falling back to its Name (REST callers without a client id).
func HolderID(p contracts.Principal) string {
	if p.ClientID != "" {
		return p.ClientID
	}
	return p.Name
}

func (l *Lock) ttl(d time.Duration) time.Duration {
	if d <= 0 {
		return l.opts.DefaultTTL
	}
	if d > l.opts.MaxTTL {
		return l.opts.MaxTTL
	}
	return d
}

func cp(le *contracts.Lease) *contracts.Lease {
	if le == nil {
		return nil
	}
	c := *le
	return &c
}

func (l *Lock) emit(k Kind, by contracts.Principal, prev *contracts.Lease, reason string) {
	if l.opts.OnEvent != nil {
		l.opts.OnEvent(Event{Kind: k, At: l.opts.Now(), By: by, Lease: cp(l.lease), Prev: prev, Reason: reason})
	}
}

// expireLocked releases an expired lease, emitting Expired.
func (l *Lock) expireLocked(now time.Time) {
	if l.lease != nil && !now.Before(l.lease.ExpiresAt) {
		prev := l.lease
		l.lease = nil
		l.emit(Expired, contracts.Principal{Name: "system", Source: contracts.SourceSystem}, prev, "lease expired")
	}
}

func lockedErr(le *contracts.Lease) error {
	e := contracts.Errf(contracts.ErrLocked, "configuration lock held by "+le.Holder)
	e.Details = map[string]any{"holder": le.Holder, "source": string(le.Source), "expires_at": le.ExpiresAt}
	return e
}

func (l *Lock) newLease(p contracts.Principal, ttl time.Duration, now time.Time) *contracts.Lease {
	ttl = l.ttl(ttl)
	return &contracts.Lease{Holder: HolderID(p), Source: p.Source, AcquiredAt: now, ExpiresAt: now.Add(ttl), TTL: contracts.Duration(ttl)}
}

func badHolder() error {
	return contracts.Errf(contracts.ErrInvalid, "principal has no client id or name")
}

// Acquire takes the lock for p. If p already holds it the lease is renewed
// (with the new TTL). If someone else holds it, ErrLocked is returned with
// the current holder in Details.
func (l *Lock) Acquire(p contracts.Principal, ttl time.Duration) (contracts.Lease, error) {
	if HolderID(p) == "" {
		return contracts.Lease{}, badHolder()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.opts.Now()
	l.expireLocked(now)
	if l.lease != nil {
		if l.lease.Holder != HolderID(p) {
			return contracts.Lease{}, lockedErr(l.lease)
		}
		prev := cp(l.lease)
		t := l.ttl(ttl)
		l.lease.TTL = contracts.Duration(t)
		l.lease.ExpiresAt = now.Add(t)
		l.emit(Renewed, p, prev, "")
		return *l.lease, nil
	}
	l.lease = l.newLease(p, ttl, now)
	l.emit(Acquired, p, nil, "")
	return *l.lease, nil
}

// Heartbeat extends the holder's lease by its TTL.
func (l *Lock) Heartbeat(p contracts.Principal) (contracts.Lease, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.opts.Now()
	l.expireLocked(now)
	if l.lease == nil {
		return contracts.Lease{}, contracts.Errf(contracts.ErrConflict, "configuration lock not held")
	}
	if l.lease.Holder != HolderID(p) {
		return contracts.Lease{}, lockedErr(l.lease)
	}
	l.lease.ExpiresAt = now.Add(time.Duration(l.lease.TTL))
	return *l.lease, nil
}

// Release frees the lock; only the holder may release.
func (l *Lock) Release(p contracts.Principal) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.expireLocked(l.opts.Now())
	if l.lease == nil {
		return contracts.Errf(contracts.ErrConflict, "configuration lock not held")
	}
	if l.lease.Holder != HolderID(p) {
		return lockedErr(l.lease)
	}
	prev := l.lease
	l.lease = nil
	l.emit(Released, p, prev, "")
	return nil
}

// ForceRelease frees the lock regardless of holder (audited).
func (l *Lock) ForceRelease(p contracts.Principal) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.expireLocked(l.opts.Now())
	if l.lease == nil {
		return contracts.Errf(contracts.ErrConflict, "configuration lock not held")
	}
	prev := l.lease
	l.lease = nil
	l.emit(ForceReleased, p, prev, "")
	return nil
}

// ForceTakeover makes p the holder regardless of the current holder (audited).
func (l *Lock) ForceTakeover(p contracts.Principal, ttl time.Duration) (contracts.Lease, error) {
	if HolderID(p) == "" {
		return contracts.Lease{}, badHolder()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.opts.Now()
	l.expireLocked(now)
	prev := l.lease
	l.lease = l.newLease(p, ttl, now)
	l.emit(ForceTakeover, p, prev, "")
	return *l.lease, nil
}

// ReleaseHolder releases the lock if it is held by holderID (clean detach of
// the holder's last attachment). It reports whether a release happened.
func (l *Lock) ReleaseHolder(holderID, reason string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.expireLocked(l.opts.Now())
	if l.lease == nil || l.lease.Holder != holderID {
		return false
	}
	prev := l.lease
	l.lease = nil
	l.emit(AutoReleased, contracts.Principal{Name: holderID, ClientID: holderID, Source: prev.Source}, prev, reason)
	return true
}

// Check returns nil if p currently holds an unexpired lease.
func (l *Lock) Check(p contracts.Principal) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.expireLocked(l.opts.Now())
	if l.lease == nil {
		return contracts.Errf(contracts.ErrLocked, "configuration lock required")
	}
	if l.lease.Holder != HolderID(p) {
		return lockedErr(l.lease)
	}
	return nil
}

// Current returns a copy of the current lease, or nil.
func (l *Lock) Current() *contracts.Lease {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.expireLocked(l.opts.Now())
	return cp(l.lease)
}

// Sweep expires the lease if its TTL has elapsed. The session manager calls
// it periodically so expiry is observed even without lock traffic.
func (l *Lock) Sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.expireLocked(l.opts.Now())
}
