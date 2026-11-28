package portmgr

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"

	"github.com/perrosenlind/consoleserver/internal/agent/wire"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// DefaultRingSize is the default per-port ring budget in bytes.
const DefaultRingSize = 1 << 20

// chunkOverhead is the bookkeeping cost charged per chunk against the ring's
// byte budget, so that many tiny reads cannot blow past the memory budget.
const chunkOverhead = 64

// maxBatchBytes bounds how much payload one Subscription.Next call returns.
const maxBatchBytes = 64 << 10

// ErrClosed is returned by Subscription.Next once the ring is closed (port
// explicitly closed) or the subscription itself was closed.
var ErrClosed = errors.New("portmgr: closed")

// Ring is a bounded, append-only sequence of frames with monotonic seqs.
// Appends never block: old chunks are evicted to make room. Subscribers hold
// a cursor and pull at their own pace; one that falls behind the tail gets a
// Gap frame and jumps forward. The writer (port reader goroutine) therefore
// never waits for any consumer.
type Ring struct {
	mu      sync.Mutex
	buf     []wire.Frame // deque: live entries are buf[start:]
	start   int
	used    int // payload + overhead bytes
	max     int
	nextSeq uint64
	closed  bool
	subs    map[*Subscription]struct{}
	epoch   string
	nowNS   func() int64
}

// NewRing returns a ring with the given byte budget (<=0: DefaultRingSize).
func NewRing(maxBytes int) *Ring {
	if maxBytes <= 0 {
		maxBytes = DefaultRingSize
	}
	var e [8]byte
	_, _ = rand.Read(e[:])
	return &Ring{
		max:     maxBytes,
		nextSeq: 1,
		subs:    make(map[*Subscription]struct{}),
		epoch:   hex.EncodeToString(e[:]),
		nowNS:   func() int64 { return contracts.Now().UnixNano() },
	}
}

// Epoch is a random identifier of this ring instance. A consumer that sees a
// different epoch must assume seqs were reset (agent restart).
func (r *Ring) Epoch() string { return r.epoch }

// Append stores a frame of type typ with a copy of data, returning it.
func (r *Ring) Append(typ byte, data []byte) wire.Frame {
	var p []byte
	if len(data) > 0 {
		p = make([]byte, len(data))
		copy(p, data)
	}
	r.mu.Lock()
	f := wire.Frame{Type: typ, Seq: r.nextSeq, TS: r.nowNS(), Payload: p}
	r.nextSeq++
	cost := len(p) + chunkOverhead
	for r.used+cost > r.max && r.start < len(r.buf) {
		r.used -= len(r.buf[r.start].Payload) + chunkOverhead
		r.buf[r.start] = wire.Frame{}
		r.start++
	}
	if r.start > 0 && r.start >= len(r.buf)/2 {
		n := copy(r.buf, r.buf[r.start:])
		clear(r.buf[n:])
		r.buf = r.buf[:n]
		r.start = 0
	}
	r.buf = append(r.buf, f)
	r.used += cost
	for s := range r.subs {
		s.poke()
	}
	r.mu.Unlock()
	return f
}

// Bounds returns (tail, head): the oldest retained seq and the newest seq.
// When the ring is empty tail == head+1.
func (r *Ring) Bounds() (tail, head uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.boundsLocked()
}

func (r *Ring) boundsLocked() (tail, head uint64) {
	head = r.nextSeq - 1
	if r.start < len(r.buf) {
		return r.buf[r.start].Seq, head
	}
	return r.nextSeq, head
}

// Close wakes all subscribers; they return ErrClosed once drained.
func (r *Ring) Close() {
	r.mu.Lock()
	r.closed = true
	for s := range r.subs {
		s.poke()
	}
	r.mu.Unlock()
}

// Subscribe attaches a cursor. fromSeq is the first seq wanted (inclusive);
// live=true ignores fromSeq and starts after the current head. A fromSeq
// beyond head+1 (e.g. a consumer from a previous agent epoch) starts at the
// tail so the consumer can detect the reset from the lower seq.
func (r *Ring) Subscribe(fromSeq uint64, live bool) *Subscription {
	r.mu.Lock()
	defer r.mu.Unlock()
	tail, head := r.boundsLocked()
	cur := fromSeq
	switch {
	case live:
		cur = head + 1
	case cur == 0:
		cur = tail
		if cur > 1 {
			cur = 1 // report everything before tail as a gap
		}
	case cur > head+1:
		cur = tail
	}
	s := &Subscription{r: r, cursor: cur, notify: make(chan struct{}, 1), done: make(chan struct{})}
	r.subs[s] = struct{}{}
	s.poke()
	return s
}

// Subscription is a cursor into a Ring.
type Subscription struct {
	r      *Ring
	cursor uint64
	notify chan struct{}
	done   chan struct{}
	once   sync.Once
	lost   uint64 // total seqs lost to gaps (stats)
}

func (s *Subscription) poke() {
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

// Close detaches the subscription.
func (s *Subscription) Close() {
	s.once.Do(func() {
		s.r.mu.Lock()
		delete(s.r.subs, s)
		s.r.mu.Unlock()
		close(s.done)
	})
}

// Cursor returns the next seq this subscription will deliver.
func (s *Subscription) Cursor() uint64 {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	return s.cursor
}

// Lost returns the total number of seqs this subscriber skipped via gaps.
func (s *Subscription) Lost() uint64 {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	return s.lost
}

// Next blocks until frames are available and returns a batch, starting with
// a Gap frame if the cursor fell behind the ring tail. Returned payloads are
// shared and must not be modified. Only one goroutine may call Next.
func (s *Subscription) Next(ctx context.Context) ([]wire.Frame, error) {
	for {
		if out, err := s.take(); out != nil || err != nil {
			return out, err
		}
		select {
		case <-s.notify:
		case <-s.done:
			return nil, ErrClosed
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (s *Subscription) take() ([]wire.Frame, error) {
	r := s.r
	r.mu.Lock()
	defer r.mu.Unlock()
	select {
	case <-s.done:
		return nil, ErrClosed
	default:
	}
	tail, head := r.boundsLocked()
	var out []wire.Frame
	if s.cursor < tail {
		lost := tail - s.cursor
		out = append(out, wire.GapFrame(s.cursor, lost, r.nowNS()))
		s.lost += lost
		s.cursor = tail
	}
	if s.cursor <= head {
		i := r.start + int(s.cursor-tail)
		bytes := 0
		for ; i < len(r.buf) && bytes < maxBatchBytes; i++ {
			out = append(out, r.buf[i])
			bytes += len(r.buf[i].Payload)
		}
		s.cursor = r.buf[i-1].Seq + 1
		if s.cursor <= head {
			s.poke() // more pending
		}
	}
	if out == nil && r.closed {
		return nil, ErrClosed
	}
	return out, nil
}
