package trigger

import (
	"time"
)

// Clock abstracts time for tests.
type Clock interface {
	Now() time.Time
	// AfterFunc runs f after d (in its own goroutine) and returns a stop func.
	AfterFunc(d time.Duration, f func()) (stop func() bool)
}

// RealClock is the wall clock.
type RealClock struct{}

func (RealClock) Now() time.Time { return time.Now().UTC() }
func (RealClock) AfterFunc(d time.Duration, f func()) func() bool {
	return time.AfterFunc(d, f).Stop
}

// maxLimiterKeys bounds per-trigger limiter state (one key per session or
// syslog host). The least recently used key is evicted beyond this.
const maxLimiterKeys = 1024

type keyState struct {
	lastMatch time.Time
	lastFire  time.Time
	fires     []time.Time // ring of recent fire times for rate limiting (len <= RateMax)
	used      time.Time
}

// limiter decides whether a match fires.
type limiter struct {
	keys map[string]*keyState
}

func newLimiter() *limiter { return &limiter{keys: map[string]*keyState{}} }

// allow records a match for key at now and reports whether it may fire.
func (l *limiter) allow(lim Limits, key string, now time.Time) bool {
	st := l.keys[key]
	if st == nil {
		if len(l.keys) >= maxLimiterKeys {
			l.evictOldest()
		}
		st = &keyState{}
		l.keys[key] = st
	}
	st.used = now
	prevMatch := st.lastMatch
	st.lastMatch = now
	if d := time.Duration(lim.Debounce); d > 0 && !prevMatch.IsZero() && now.Sub(prevMatch) < d {
		return false
	}
	if d := time.Duration(lim.Cooldown); d > 0 && !st.lastFire.IsZero() && now.Sub(st.lastFire) < d {
		return false
	}
	if lim.RateMax > 0 {
		per := time.Duration(lim.RatePer)
		kept := st.fires[:0]
		for _, t := range st.fires {
			if now.Sub(t) < per {
				kept = append(kept, t)
			}
		}
		st.fires = kept
		if len(st.fires) >= lim.RateMax {
			return false
		}
		st.fires = append(st.fires, now)
	}
	st.lastFire = now
	return true
}

func (l *limiter) evictOldest() {
	var oldK string
	var oldT time.Time
	for k, s := range l.keys {
		if oldK == "" || s.used.Before(oldT) {
			oldK, oldT = k, s.used
		}
	}
	delete(l.keys, oldK)
}
