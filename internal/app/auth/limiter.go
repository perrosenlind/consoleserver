package auth

import (
	"container/list"
	"math"
	"sync"
	"time"
)

// lru is a bounded map: when full, the least recently used entry is
// evicted. Not safe for concurrent use (callers lock).
type lru[V any] struct {
	max int
	ll  *list.List
	m   map[string]*list.Element
}

type lruEntry[V any] struct {
	key string
	v   V
}

func newLRU[V any](max int) *lru[V] {
	return &lru[V]{max: max, ll: list.New(), m: map[string]*list.Element{}}
}

func (c *lru[V]) get(k string) (V, bool) {
	if el, ok := c.m[k]; ok {
		c.ll.MoveToFront(el)
		return el.Value.(*lruEntry[V]).v, true
	}
	var zero V
	return zero, false
}

func (c *lru[V]) put(k string, v V) {
	if el, ok := c.m[k]; ok {
		el.Value.(*lruEntry[V]).v = v
		c.ll.MoveToFront(el)
		return
	}
	for c.ll.Len() >= c.max {
		old := c.ll.Back()
		c.ll.Remove(old)
		delete(c.m, old.Value.(*lruEntry[V]).key)
	}
	c.m[k] = c.ll.PushFront(&lruEntry[V]{key: k, v: v})
}

func (c *lru[V]) del(k string) {
	if el, ok := c.m[k]; ok {
		c.ll.Remove(el)
		delete(c.m, k)
	}
}

func (c *lru[V]) len() int { return c.ll.Len() }

// LimiterConfig tunes brute-force protection (ADR-028 §3). Zero values
// select the ADR defaults.
type LimiterConfig struct {
	FreeFailures int           // consecutive failures before lockout (5)
	BaseLockout  time.Duration // first lockout (30s), doubling per further failure
	MaxLockout   time.Duration // cap (15m)
	IPBurst      int           // attempts per IP per window (20)
	IPWindow     time.Duration // refill window (5m)
	MaxEntries   int           // per map (4096)
}

func (c *LimiterConfig) defaults() {
	if c.FreeFailures <= 0 {
		c.FreeFailures = 5
	}
	if c.BaseLockout <= 0 {
		c.BaseLockout = 30 * time.Second
	}
	if c.MaxLockout <= 0 {
		c.MaxLockout = 15 * time.Minute
	}
	if c.IPBurst <= 0 {
		c.IPBurst = 20
	}
	if c.IPWindow <= 0 {
		c.IPWindow = 5 * time.Minute
	}
	if c.MaxEntries <= 0 {
		c.MaxEntries = 4096
	}
}

type userFail struct {
	failures    int
	lockedUntil time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter tracks login failures per username and attempts per remote IP in
// two bounded LRUs.
type Limiter struct {
	cfg   LimiterConfig
	mu    sync.Mutex
	users *lru[userFail]
	ips   *lru[bucket]
}

// NewLimiter returns a limiter.
func NewLimiter(cfg LimiterConfig) *Limiter {
	cfg.defaults()
	return &Limiter{cfg: cfg, users: newLRU[userFail](cfg.MaxEntries), ips: newLRU[bucket](cfg.MaxEntries)}
}

// AllowIP consumes one attempt from the IP's bucket. It returns the wait
// until the next attempt is allowed when the bucket is empty.
func (l *Limiter) AllowIP(ip string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	burst := float64(l.cfg.IPBurst)
	rate := burst / l.cfg.IPWindow.Seconds() // tokens per second
	b, ok := l.ips.get(ip)
	if !ok {
		b = bucket{tokens: burst, last: now}
	}
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens = math.Min(burst, b.tokens+el*rate)
	}
	b.last = now
	if b.tokens < 1 {
		l.ips.put(ip, b)
		return false, time.Duration((1 - b.tokens) / rate * float64(time.Second))
	}
	b.tokens--
	l.ips.put(ip, b)
	return true, 0
}

// Locked reports whether username is locked out and for how long.
func (l *Limiter) Locked(username string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, ok := l.users.get(username)
	if !ok || !now.Before(f.lockedUntil) {
		return false, 0
	}
	return true, f.lockedUntil.Sub(now)
}

// Fail records a failed attempt. It returns true when this failure starts
// (or extends) a lockout, with its duration.
func (l *Limiter) Fail(username string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, _ := l.users.get(username)
	f.failures++
	var d time.Duration
	if over := f.failures - l.cfg.FreeFailures; over >= 0 {
		d = l.cfg.BaseLockout
		for i := 0; i < over && d < l.cfg.MaxLockout; i++ {
			d *= 2
		}
		d = min(d, l.cfg.MaxLockout)
		f.lockedUntil = now.Add(d)
	}
	l.users.put(username, f)
	return d > 0, d
}

// Success clears the failure count of username.
func (l *Limiter) Success(username string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.users.del(username)
}

// sizes returns the map sizes (tests).
func (l *Limiter) sizes() (int, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.users.len(), l.ips.len()
}
