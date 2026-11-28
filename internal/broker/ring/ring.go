// Package ring implements the broker session ring (ADR-002): a byte-budgeted,
// bounded buffer of contracts.Frame with a monotonic per-session sequence
// number and any number (bounded) of cursor-based subscribers.
//
// Design: a single mutex protects the frame queue and all subscriber cursors.
// The producer (Append) only copies the frame in, evicts old frames to stay
// within the byte budget and performs a non-blocking notify on each
// subscriber. Each subscriber has its own goroutine that copies frames out
// under the lock and delivers them on a bounded channel; when a subscriber's
// cursor has fallen behind the ring tail it receives a synthetic EvGap frame
// (Seq = last lost seq, Count > 0, Data from_seq/to_seq) and jumps forward to
// the tail. The producer therefore never blocks
// on a consumer and there are no unbounded queues.
package ring

import (
	"errors"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// DefaultBudget is the default ring size (docs/02-interfaces.md broker.session_ring).
const DefaultBudget = 256 << 10

// FrameOverhead is the accounting cost added to each frame on top of its
// payload, so that many tiny frames are bounded too.
const FrameOverhead = 64

// DefaultSubscriberBuffer is the default per-subscriber channel capacity.
const DefaultSubscriberBuffer = 256

// DefaultMaxSubscribers bounds concurrent subscribers per ring.
const DefaultMaxSubscribers = 64

const batchSize = 64

var (
	ErrClosed      = errors.New("ring: closed")
	ErrTooManySubs = errors.New("ring: too many subscribers")
)

// Option configures a Ring.
type Option func(*Ring)

// WithMaxSubscribers bounds the number of concurrent subscribers.
func WithMaxSubscribers(n int) Option { return func(r *Ring) { r.maxSubs = n } }

// WithStartSeq makes the first appended frame get seq n (n >= 1), so a
// session restored after a broker restart keeps monotonic sequence numbers.
func WithStartSeq(n uint64) Option {
	return func(r *Ring) {
		if n >= 1 && n < FromTail {
			r.next = n
		}
	}
}

// WithSeed pre-fills the ring with frames retained by a previous instance
// of the same session (broker restart), keeping their seqs, so a restored
// session replays its history. Only the newest contiguous run of frames
// ending exactly at the start seq - 1 (see WithStartSeq) is kept, oldest
// frames are dropped to fit the budget; anything else is ignored. Apply it
// after WithStartSeq.
func WithSeed(frames []contracts.Frame) Option { return func(r *Ring) { r.seed = frames } }

// WithClock overrides the timestamp source (unix ns) used for frames with TS 0
// and synthetic gap frames.
func WithClock(now func() int64) Option { return func(r *Ring) { r.now = now } }

// Ring is a bounded frame ring. All methods are safe for concurrent use.
type Ring struct {
	mu      sync.Mutex
	buf     []contracts.Frame // live frames are buf[head:]
	head    int
	bytes   int
	budget  int
	maxData int
	next    uint64 // next seq to assign; first frame gets 1
	closed  bool
	subs    map[*Sub]struct{}
	maxSubs int
	now     func() int64
	seed    []contracts.Frame // consumed by New
}

// New returns a ring with the given byte budget (<=0 means DefaultBudget).
func New(budget int, opts ...Option) *Ring {
	if budget <= 0 {
		budget = DefaultBudget
	}
	r := &Ring{
		budget:  budget,
		next:    1,
		subs:    make(map[*Sub]struct{}),
		maxSubs: DefaultMaxSubscribers,
		now:     func() int64 { return time.Now().UnixNano() },
	}
	// A single frame may use at most a quarter of the budget; larger
	// payloads are split so the ring always holds several frames.
	r.maxData = budget/4 - FrameOverhead
	if r.maxData < 1 {
		r.maxData = 1
	}
	for _, o := range opts {
		o(r)
	}
	r.applySeed()
	return r
}

// applySeed installs r.seed (see WithSeed).
func (r *Ring) applySeed() {
	seed := r.seed
	r.seed = nil
	if len(seed) == 0 || r.next <= 1 || seed[len(seed)-1].Seq != r.next-1 {
		return
	}
	// Newest contiguous run ending at next-1.
	i := len(seed) - 1
	for i > 0 && seed[i-1].Seq == seed[i].Seq-1 {
		i--
	}
	// Newest frames that fit the budget.
	total, j := 0, len(seed)
	for j > i && total+cost(&seed[j-1]) <= r.budget {
		j--
		total += cost(&seed[j])
	}
	r.buf = append(make([]contracts.Frame, 0, len(seed)-j), seed[j:]...)
	r.bytes = total
}

// Snapshot returns a copy of every retained frame, oldest first (for
// persisting the ring across a broker restart; see WithSeed). Frame data is
// shared with the ring and must not be modified.
func (r *Ring) Snapshot() []contracts.Frame {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]contracts.Frame(nil), r.buf[r.head:]...)
}

func cost(f *contracts.Frame) int { return len(f.Data) + FrameOverhead }

// Append copies f into the ring, assigning Seq (and TS if zero). Payloads larger
// than a quarter of the budget are split into several frames. It returns the
// last assigned seq, or 0 and ErrClosed if the ring is closed. Append never
// blocks on subscribers.
func (r *Ring) Append(f contracts.Frame) (uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, ErrClosed
	}
	if f.TS == 0 {
		f.TS = r.now()
	}
	data := f.Data
	var seq uint64
	for {
		part := data
		if len(part) > r.maxData {
			part = data[:r.maxData]
		}
		g := f
		if len(part) > 0 {
			g.Data = append([]byte(nil), part...)
		} else {
			g.Data = nil
		}
		seq = r.appendLocked(g)
		data = data[len(part):]
		if len(data) == 0 {
			break
		}
	}
	for s := range r.subs {
		select {
		case s.notify <- struct{}{}:
		default:
		}
	}
	return seq, nil
}

func (r *Ring) appendLocked(f contracts.Frame) uint64 {
	f.Seq = r.next
	r.next++
	c := cost(&f)
	for r.bytes+c > r.budget && r.head < len(r.buf) {
		r.bytes -= cost(&r.buf[r.head])
		r.buf[r.head] = contracts.Frame{}
		r.head++
	}
	// Compact once the dead prefix dominates, keeping memory bounded.
	if r.head > 0 && r.head >= len(r.buf)/2 {
		n := copy(r.buf, r.buf[r.head:])
		for i := n; i < len(r.buf); i++ {
			r.buf[i] = contracts.Frame{}
		}
		r.buf = r.buf[:n]
		r.head = 0
	}
	r.buf = append(r.buf, f)
	r.bytes += c
	return f.Seq
}

// tailLocked returns the seq of the oldest retained frame (== next if empty).
func (r *Ring) tailLocked() uint64 { return r.next - uint64(len(r.buf)-r.head) }

// HeadSeq returns the newest assigned seq (0 if none yet).
func (r *Ring) HeadSeq() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.next - 1
}

// TailSeq returns the oldest retained seq (HeadSeq()+1 if empty).
func (r *Ring) TailSeq() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tailLocked()
}

// Bytes returns the accounted size of retained frames.
func (r *Ring) Bytes() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bytes
}

// Read copies retained frames with seq > afterSeq, up to maxBytes of payload
// (<=0: unlimited, but at least one frame). It returns the frames, the seq to
// pass as afterSeq next time, and how many frames were lost (afterSeq fell
// behind the tail).
func (r *Ring) Read(afterSeq uint64, maxBytes int) (frames []contracts.Frame, next uint64, lost uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cursor := afterSeq + 1
	tail := r.tailLocked()
	if cursor < tail {
		lost = tail - cursor
		cursor = tail
	}
	if cursor > r.next {
		cursor = r.next
	}
	total := 0
	for i := r.head + int(cursor-tail); i < len(r.buf); i++ {
		f := r.buf[i]
		if maxBytes > 0 && len(frames) > 0 && total+len(f.Data) > maxBytes {
			break
		}
		total += len(f.Data)
		frames = append(frames, f)
	}
	return frames, cursor + uint64(len(frames)) - 1, lost
}

// Close marks the ring closed. Subscribers drain what is retained and then
// their channels are closed.
func (r *Ring) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.closed = true
	for s := range r.subs {
		select {
		case s.notify <- struct{}{}:
		default:
		}
	}
}

// Subscribers returns the current subscriber count.
func (r *Ring) Subscribers() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.subs)
}

// Sub is a ring subscription. It implements contracts.Subscription.
type Sub struct {
	r       *Ring
	out     chan contracts.Frame
	notify  chan struct{}
	done    chan struct{}
	exited  chan struct{}
	once    sync.Once
	cursor  uint64 // next seq to deliver; guarded by r.mu
	anchor  bool   // FromTail attach not yet started: follow the tail without loss; guarded by r.mu
	lost    uint64 // total frames lost; guarded by r.mu
	onClose func() // guarded by r.mu
	ended   bool   // guarded by r.mu
}

// FromTail as fromSeq makes Attach start at the oldest retained frame
// (tail inclusive), i.e. replay the whole ring then follow live.
const FromTail = ^uint64(0)

// Attach subscribes starting after fromSeq (0 = live: only frames appended
// after this call; FromTail = every retained frame, then live). buffer is
// the channel capacity (<=0: default).
func (r *Ring) Attach(fromSeq uint64, buffer int) (*Sub, error) {
	if buffer <= 0 {
		buffer = DefaultSubscriberBuffer
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, ErrClosed
	}
	if r.maxSubs > 0 && len(r.subs) >= r.maxSubs {
		r.mu.Unlock()
		return nil, ErrTooManySubs
	}
	s := &Sub{
		r:      r,
		out:    make(chan contracts.Frame, buffer),
		notify: make(chan struct{}, 1),
		done:   make(chan struct{}),
		exited: make(chan struct{}),
	}
	switch {
	case fromSeq == FromTail:
		// Frames evicted before the first batch is copied (e.g. by the
		// attach event itself on a full ring) are not a loss for a
		// "replay what is retained" subscriber: run re-anchors at the tail.
		s.cursor, s.anchor = r.tailLocked(), true
	case fromSeq == 0 || fromSeq >= r.next:
		s.cursor = r.next
	default:
		s.cursor = fromSeq + 1
	}
	r.subs[s] = struct{}{}
	r.mu.Unlock()
	go s.run()
	return s, nil
}

// Frames returns the delivery channel; it is closed when the subscription or
// the ring is closed.
func (s *Sub) Frames() <-chan contracts.Frame { return s.out }

// OnClose registers fn to run once when the subscription ends (Close or ring
// close). If the subscription has already ended, fn runs immediately.
func (s *Sub) OnClose(fn func()) {
	s.r.mu.Lock()
	if !s.ended {
		s.onClose = fn
		s.r.mu.Unlock()
		return
	}
	s.r.mu.Unlock()
	fn()
}

// Lost returns the total number of frames this subscriber missed.
func (s *Sub) Lost() uint64 {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	return s.lost
}

// Close ends the subscription and waits for its goroutine to exit.
func (s *Sub) Close() error {
	s.once.Do(func() { close(s.done) })
	<-s.exited
	return nil
}

func (s *Sub) run() {
	defer func() {
		s.r.mu.Lock()
		delete(s.r.subs, s)
		s.ended = true
		fn := s.onClose
		s.r.mu.Unlock()
		close(s.out)
		if fn != nil {
			fn()
		}
		close(s.exited)
	}()
	batch := make([]contracts.Frame, 0, batchSize)
	r := s.r
	for {
		r.mu.Lock()
		tail := r.tailLocked()
		var lost, from uint64
		if s.anchor && s.cursor < tail {
			s.cursor = tail
		}
		s.anchor = false
		if s.cursor < tail {
			from = s.cursor
			lost = tail - s.cursor
			s.cursor = tail
			s.lost += lost
		}
		batch = batch[:0]
		for i := r.head + int(s.cursor-tail); i < len(r.buf) && len(batch) < batchSize; i++ {
			batch = append(batch, r.buf[i])
		}
		s.cursor += uint64(len(batch))
		closed := r.closed
		r.mu.Unlock()

		if lost > 0 {
			// Seq is the last lost seq: the next frame delivered is tail.
			gap := contracts.Frame{Seq: tail - 1, TS: r.now(), Dir: contracts.DirEvent, Event: &contracts.SessionEvent{
				Type: contracts.EvGap, Count: lost, Message: "subscriber fell behind ring tail",
				Data: map[string]any{"from_seq": from, "to_seq": tail - 1},
			}}
			if !s.send(gap) {
				return
			}
		}
		for i := range batch {
			if !s.send(batch[i]) {
				return
			}
			batch[i] = contracts.Frame{}
		}
		if len(batch) > 0 || lost > 0 {
			continue
		}
		if closed {
			return
		}
		select {
		case <-s.notify:
		case <-s.done:
			return
		}
	}
}

func (s *Sub) send(f contracts.Frame) bool {
	select {
	case s.out <- f:
		return true
	case <-s.done:
		return false
	}
}
