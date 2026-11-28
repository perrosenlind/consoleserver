// Package store defines the broker's persistence interface (bookmarks, session
// metadata, audit events, agent stream cursors) and an in-memory
// implementation for tests and development. The DB-backed implementation is
// supplied at integration time.
package store

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// StateSuspended marks a session that was open when the broker shut down
// (serial port left open in the agent); it is restored at the next start.
const StateSuspended contracts.SessionState = "suspended"

// SessionRecord is the persisted metadata of a session.
type SessionRecord struct {
	ID        string                 `json:"id"`
	Kind      contracts.SessionKind  `json:"kind"`
	Target    string                 `json:"target"` // adapter id for serial
	Title     string                 `json:"title"`
	LogKey    string                 `json:"log_key"` // directory under logs/ (adapter id for serial)
	State     contracts.SessionState `json:"state,omitempty"`
	TXMode    contracts.TXMode       `json:"tx_mode,omitempty"`
	HeadSeq   uint64                 `json:"head_seq,omitempty"` // newest session seq when saved
	CreatedAt time.Time              `json:"created_at"`
	ClosedAt  *time.Time             `json:"closed_at,omitempty"`
}

// Store is what the broker needs from persistence. Implementations must be
// safe for concurrent use. The broker never calls Store while holding a
// session's serial-path locks; audit events are written from a bounded
// asynchronous queue.
type Store interface {
	AppendEvent(ctx context.Context, ev contracts.Event) error
	SaveBookmark(ctx context.Context, b contracts.Bookmark) error
	ListBookmarks(ctx context.Context, sessionID string) ([]contracts.Bookmark, error)
	SaveSession(ctx context.Context, rec SessionRecord) error
	GetSession(ctx context.Context, id string) (SessionRecord, error)
	// ListOpenSessions returns sessions without ClosedAt (open or
	// suspended at the last broker stop / crash), oldest first.
	ListOpenSessions(ctx context.Context) ([]SessionRecord, error)
	// Agent stream cursor per agent port key, so a restarted broker can
	// resume from the agent ring without losing output.
	GetAgentCursor(ctx context.Context, key string) (c AgentCursor, ok bool, err error)
	SetAgentCursor(ctx context.Context, key string, c AgentCursor) error
}

// AgentCursor is a position in an agent port ring: the ring epoch (the
// agent's X-CSD-Ring-Epoch; "" = unknown, e.g. a legacy cursor) and the
// last agent seq consumed. A seq is only meaningful within its epoch.
type AgentCursor struct {
	Epoch string `json:"epoch,omitempty"`
	Seq   uint64 `json:"seq"`
}

// Memory is an in-memory Store. Events are bounded to MaxEvents (oldest dropped).
type Memory struct {
	mu        sync.Mutex
	MaxEvents int
	events    []contracts.Event
	bookmarks map[string][]contracts.Bookmark
	sessions  map[string]SessionRecord
	cursors   map[string]AgentCursor
}

// NewMemory returns an empty in-memory store keeping at most 10000 events.
func NewMemory() *Memory {
	return &Memory{
		MaxEvents: 10000,
		bookmarks: map[string][]contracts.Bookmark{},
		sessions:  map[string]SessionRecord{},
		cursors:   map[string]AgentCursor{},
	}
}

func (m *Memory) AppendEvent(_ context.Context, ev contracts.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, ev)
	if m.MaxEvents > 0 && len(m.events) > m.MaxEvents {
		m.events = append(m.events[:0:0], m.events[len(m.events)-m.MaxEvents:]...)
	}
	return nil
}

// Events returns a copy of stored events (optionally filtered by category).
func (m *Memory) Events(category string) []contracts.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []contracts.Event
	for _, e := range m.events {
		if category == "" || e.Category == category {
			out = append(out, e)
		}
	}
	return out
}

func (m *Memory) SaveBookmark(_ context.Context, b contracts.Bookmark) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bookmarks[b.SessionID] = append(m.bookmarks[b.SessionID], b)
	return nil
}

func (m *Memory) ListBookmarks(_ context.Context, sessionID string) ([]contracts.Bookmark, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := append([]contracts.Bookmark(nil), m.bookmarks[sessionID]...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS.Before(out[j].TS) })
	return out, nil
}

func (m *Memory) SaveSession(_ context.Context, rec SessionRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[rec.ID] = rec
	return nil
}

func (m *Memory) GetSession(_ context.Context, id string) (SessionRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.sessions[id]
	if !ok {
		return r, contracts.Errf(contracts.ErrNotFound, "session not found")
	}
	return r, nil
}

func (m *Memory) ListOpenSessions(_ context.Context) ([]SessionRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []SessionRecord
	for _, r := range m.sessions {
		if r.ClosedAt == nil {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *Memory) GetAgentCursor(_ context.Context, key string) (AgentCursor, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.cursors[key]
	return v, ok, nil
}

func (m *Memory) SetAgentCursor(_ context.Context, key string, c AgentCursor) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cursors[key] = c
	return nil
}
