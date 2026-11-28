package riskapi

import (
	"sync"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Stream defaults.
const (
	DefaultStreamQueue = 256
	DefaultMaxStreams  = 64
)

// hub fans approval changes out to SSE streams and long-pollers. publish
// never blocks: a stream whose queue is full is marked overflowed and closed.
type hub struct {
	qlen, max int

	mu      sync.Mutex
	subs    map[*streamSub]struct{}
	changed chan struct{} // closed and replaced on every publish
}

type streamSub struct {
	ch       chan contracts.Approval
	overflow chan struct{} // closed on overflow or hub close
	once     sync.Once
}

func newHub(qlen, max int) *hub {
	if qlen <= 0 {
		qlen = DefaultStreamQueue
	}
	if max <= 0 {
		max = DefaultMaxStreams
	}
	return &hub{qlen: qlen, max: max, subs: map[*streamSub]struct{}{}, changed: make(chan struct{})}
}

func (s *streamSub) stop() { s.once.Do(func() { close(s.overflow) }) }

// subscribe returns a stream or nil when MaxStreams is reached.
func (h *hub) subscribe() *streamSub {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.subs) >= h.max {
		return nil
	}
	s := &streamSub{ch: make(chan contracts.Approval, h.qlen), overflow: make(chan struct{})}
	h.subs[s] = struct{}{}
	return s
}

func (h *hub) unsubscribe(s *streamSub) {
	h.mu.Lock()
	delete(h.subs, s)
	h.mu.Unlock()
}

func (h *hub) publish(a contracts.Approval) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs {
		select {
		case s.ch <- a:
		default:
			s.stop()
			delete(h.subs, s)
		}
	}
	close(h.changed)
	h.changed = make(chan struct{})
}

// wait returns a channel closed at the next publish.
func (h *hub) wait() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.changed
}

func (h *hub) closeAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs {
		s.stop()
		delete(h.subs, s)
	}
}

func (h *hub) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}
