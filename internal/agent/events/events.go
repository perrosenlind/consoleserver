// Package events is the agent's bounded HostEvent log with long-poll access
// (GET /agent/v1/events?since=<seq>).
//
// Semantics: since=N returns events with Seq > N (oldest first). since=0
// returns everything retained. since beyond the current head (a cursor from
// a previous agent run) is treated as 0. If events after N were already evicted from
// the bounded log, the response starts with a synthetic event of type
// "events.gap" (Seq 0) whose Data["lost"] is the number of missed events.
// When nothing newer than N exists the handler waits up to `wait`
// (default 25s, max MaxWait) and returns [] on timeout.
package events

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// DefaultCapacity is the default number of retained events.
const DefaultCapacity = 1024

// GapType is the synthetic event type reporting evicted events.
const GapType = "events.gap"

// Log is a bounded ring of HostEvents.
type Log struct {
	mu      sync.Mutex
	buf     []contracts.HostEvent // ring storage
	start   int                   // index of oldest
	n       int
	nextSeq uint64
	changed chan struct{} // closed and replaced on every Emit
	now     func() time.Time
}

// New returns a Log retaining up to capacity events (<=0: DefaultCapacity).
func New(capacity int) *Log {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &Log{buf: make([]contracts.HostEvent, capacity), nextSeq: 1, changed: make(chan struct{}), now: contracts.Now}
}

// Emit appends an event and wakes waiters.
func (l *Log) Emit(typ, key string, data map[string]any) contracts.HostEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	ev := contracts.HostEvent{Seq: l.nextSeq, TS: l.now(), Type: typ, Key: key, Data: data}
	l.nextSeq++
	idx := (l.start + l.n) % len(l.buf)
	if l.n == len(l.buf) {
		l.start = (l.start + 1) % len(l.buf)
	} else {
		l.n++
	}
	l.buf[idx] = ev
	close(l.changed)
	l.changed = make(chan struct{})
	return ev
}

// Head returns the newest seq (0 if none).
func (l *Log) Head() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.nextSeq - 1
}

// Since returns up to limit events with Seq > since, a gap event first if
// some were evicted, and a channel closed on the next Emit.
func (l *Log) Since(since uint64, limit int) ([]contracts.HostEvent, <-chan struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if limit <= 0 || limit > len(l.buf) {
		limit = len(l.buf)
	}
	var out []contracts.HostEvent
	if l.n == 0 {
		return out, l.changed
	}
	if since > l.nextSeq-1 {
		// Cursor from a previous agent run (seqs reset): restart from the
		// beginning so the client sees lower seqs and can resync.
		since = 0
	}
	oldest := l.buf[l.start].Seq
	if since+1 < oldest {
		out = append(out, contracts.HostEvent{TS: l.now(), Type: GapType,
			Data: map[string]any{"lost": oldest - since - 1, "first_available": oldest}})
		since = oldest - 1
		limit++ // the synthetic gap does not count against limit
	}
	for i := 0; i < l.n && len(out) < limit; i++ {
		ev := l.buf[(l.start+i)%len(l.buf)]
		if ev.Seq > since {
			out = append(out, ev)
		}
	}
	return out, l.changed
}

// Wait returns events after since, waiting up to wait for at least one.
func (l *Log) Wait(ctx context.Context, since uint64, limit int, wait time.Duration) ([]contracts.HostEvent, error) {
	t := time.NewTimer(wait)
	defer t.Stop()
	for {
		evs, ch := l.Since(since, limit)
		if len(evs) > 0 {
			return evs, nil
		}
		select {
		case <-ch:
		case <-t.C:
			return []contracts.HostEvent{}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// MaxWait bounds the long-poll wait.
const MaxWait = 60 * time.Second

// Handler serves GET ?since=N&wait=25s&limit=N as JSON []HostEvent.
func (l *Log) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		var since uint64
		if s := q.Get("since"); s != "" {
			v, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				writeErr(w, http.StatusBadRequest, contracts.ErrInvalid, "since must be an unsigned integer")
				return
			}
			since = v
		}
		wait := 25 * time.Second
		if s := q.Get("wait"); s != "" {
			d, err := time.ParseDuration(s)
			if err != nil || d < 0 {
				writeErr(w, http.StatusBadRequest, contracts.ErrInvalid, "wait must be a non-negative duration")
				return
			}
			wait = min(d, MaxWait)
		}
		limit := 0
		if s := q.Get("limit"); s != "" {
			v, err := strconv.Atoi(s)
			if err != nil || v < 0 {
				writeErr(w, http.StatusBadRequest, contracts.ErrInvalid, "limit must be a non-negative integer")
				return
			}
			limit = v
		}
		evs, err := l.Wait(r.Context(), since, limit, wait)
		if err != nil {
			return // client went away
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-CSD-Events-Head", strconv.FormatUint(l.Head(), 10))
		_ = json.NewEncoder(w).Encode(evs)
	})
}

func writeErr(w http.ResponseWriter, status int, code contracts.ErrorCode, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": contracts.Errf(code, msg)})
}
