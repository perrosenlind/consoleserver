// Package timeline merges events, bookmarks, syslog and (optionally)
// console line summaries into one chronological view with time-cursor
// pagination (§54). It is opt-in and never touches the terminal stream.
package timeline

import (
	"container/heap"
	"context"
	"encoding/base64"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/app/trigger"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Kind of a timeline item.
type Kind string

const (
	KindEvent    Kind = "event"
	KindBookmark Kind = "bookmark"
	KindSyslog   Kind = "syslog"
	KindConsole  Kind = "console"
)

// DefaultKinds are shown when the caller does not choose (console lines are
// opt-in so the timeline does not clutter, §54).
var DefaultKinds = []Kind{KindEvent, KindBookmark, KindSyslog}

// Item is one timeline entry.
type Item struct {
	TS        time.Time      `json:"ts"`
	Kind      Kind           `json:"kind"`
	ID        string         `json:"id"`
	Title     string         `json:"title"`
	Text      string         `json:"text,omitempty"`
	Severity  string         `json:"severity,omitempty"`
	SessionID string         `json:"session_id,omitempty"`
	AdapterID string         `json:"adapter_id,omitempty"`
	DeviceID  string         `json:"device_id,omitempty"`
	Host      string         `json:"host,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
}

// Query selects a window of the timeline.
type Query struct {
	From       time.Time // inclusive (zero = unbounded)
	To         time.Time // exclusive (zero = now)
	Kinds      []Kind
	SessionIDs []string
	DeviceIDs  []string
	Hosts      []string // syslog hosts
	Text       string
	Limit      int // default 200, max 1000
	Desc       bool
	Cursor     string
}

// Source supplies items of one kind. Fetch must return items within
// [q.From, q.To) honouring the filters it understands, sorted by TS in the
// requested direction, at most q.Limit of them. Items exactly at the cursor
// timestamp may be returned; the merger de-duplicates them.
type Source interface {
	Kind() Kind
	Fetch(ctx context.Context, q Query) ([]Item, error)
}

// Timeline merges sources.
type Timeline struct {
	sources map[Kind]Source
	now     func() time.Time
}

// New creates a timeline over the given sources.
func New(sources ...Source) *Timeline {
	t := &Timeline{sources: map[Kind]Source{}, now: contracts.Now}
	for _, s := range sources {
		if s != nil {
			t.sources[s.Kind()] = s
		}
	}
	return t
}

// Kinds returns the available source kinds.
func (t *Timeline) Kinds() []Kind {
	var out []Kind
	for k := range t.sources {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// cursor is the position after the last returned item.
type cursor struct {
	ts   int64
	kind Kind
	id   string
}

func encodeCursor(it Item) string {
	raw := fmt.Sprintf("%d|%s|%s", it.TS.UnixNano(), it.Kind, it.ID)
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func decodeCursor(s string) (cursor, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return cursor{}, err
	}
	parts := strings.SplitN(string(b), "|", 3)
	if len(parts) != 3 {
		return cursor{}, fmt.Errorf("malformed")
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return cursor{}, err
	}
	return cursor{ts: ts, kind: Kind(parts[1]), id: parts[2]}, nil
}

// less orders items by (ts, kind, id).
func less(a, b Item) bool {
	if !a.TS.Equal(b.TS) {
		return a.TS.Before(b.TS)
	}
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	return a.ID < b.ID
}

func afterCursor(it Item, c cursor, desc bool) bool {
	ref := Item{TS: time.Unix(0, c.ts).UTC(), Kind: c.kind, ID: c.id}
	if desc {
		return less(it, ref)
	}
	return less(ref, it)
}

type mergeHeap struct {
	lists [][]Item
	pos   []int
	idx   []int // heap of list indices
	desc  bool
}

func (h *mergeHeap) Len() int { return len(h.idx) }
func (h *mergeHeap) Less(i, j int) bool {
	a, b := h.lists[h.idx[i]][h.pos[h.idx[i]]], h.lists[h.idx[j]][h.pos[h.idx[j]]]
	if h.desc {
		return less(b, a)
	}
	return less(a, b)
}
func (h *mergeHeap) Swap(i, j int) { h.idx[i], h.idx[j] = h.idx[j], h.idx[i] }
func (h *mergeHeap) Push(x any)    { h.idx = append(h.idx, x.(int)) }
func (h *mergeHeap) Pop() any {
	v := h.idx[len(h.idx)-1]
	h.idx = h.idx[:len(h.idx)-1]
	return v
}

// Query returns one page of the merged timeline.
func (t *Timeline) Query(ctx context.Context, q Query) (contracts.Page[Item], error) {
	if q.Limit <= 0 {
		q.Limit = 200
	}
	if q.Limit > 1000 {
		q.Limit = 1000
	}
	if q.To.IsZero() {
		q.To = t.now().Add(time.Second)
	}
	kinds := q.Kinds
	if len(kinds) == 0 {
		kinds = DefaultKinds
	}
	var cur *cursor
	if q.Cursor != "" {
		c, err := decodeCursor(q.Cursor)
		if err != nil {
			return contracts.Page[Item]{}, contracts.Errf(contracts.ErrInvalid, "invalid cursor")
		}
		cur = &c
		// Narrow the window to the cursor (inclusive: same-ts items are
		// filtered below).
		cts := time.Unix(0, c.ts).UTC()
		if q.Desc {
			q.To = cts.Add(time.Nanosecond)
		} else {
			q.From = cts
		}
	}
	if !q.From.IsZero() && !q.From.Before(q.To) {
		return contracts.Page[Item]{Items: []Item{}}, nil
	}
	// Ask each source for a little more than a page so items sharing the
	// cursor timestamp do not starve the page.
	sq := q
	sq.Limit = q.Limit + 16
	h := &mergeHeap{desc: q.Desc}
	for _, k := range kinds {
		src, ok := t.sources[k]
		if !ok {
			continue
		}
		items, err := src.Fetch(ctx, sq)
		if err != nil {
			return contracts.Page[Item]{}, fmt.Errorf("timeline source %s: %w", k, err)
		}
		var kept []Item
		for _, it := range items {
			it.Kind = k
			if cur != nil && !afterCursor(it, *cur, q.Desc) {
				continue
			}
			if q.Text != "" && !strings.Contains(strings.ToLower(it.Title+" "+it.Text), strings.ToLower(q.Text)) {
				continue
			}
			kept = append(kept, it)
		}
		sort.SliceStable(kept, func(i, j int) bool {
			if q.Desc {
				return less(kept[j], kept[i])
			}
			return less(kept[i], kept[j])
		})
		if len(kept) > 0 {
			h.lists = append(h.lists, kept)
			h.pos = append(h.pos, 0)
			h.idx = append(h.idx, len(h.lists)-1)
		}
	}
	heap.Init(h)
	page := contracts.Page[Item]{Items: []Item{}}
	more := false
	for h.Len() > 0 {
		li := h.idx[0]
		it := h.lists[li][h.pos[li]]
		if len(page.Items) == q.Limit {
			more = true
			break
		}
		page.Items = append(page.Items, it)
		h.pos[li]++
		if h.pos[li] >= len(h.lists[li]) {
			heap.Pop(h)
		} else {
			heap.Fix(h, 0)
		}
	}
	// A source that returned a full batch may have more beyond it.
	if !more {
		for _, l := range h.lists {
			if len(l) >= sq.Limit {
				more = true
			}
		}
	}
	if more && len(page.Items) > 0 {
		page.NextCursor = encodeCursor(page.Items[len(page.Items)-1])
	}
	return page, nil
}

// --- adapters ----------------------------------------------------------------

func anyMatch(list []string, v string) bool {
	if len(list) == 0 {
		return true
	}
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// EventSource exposes an events.EventStore (excluding syslog-category events
// when a dedicated syslog source is used).
type EventSource struct {
	Store events.EventStore
	// ExcludeCategories hides categories (e.g. "notify" delivery noise).
	ExcludeCategories []string
}

func (EventSource) Kind() Kind { return KindEvent }

// Fetch reads the whole window (bounded to 20 store pages) before sorting by
// TS: event IDs follow publish order, which can differ from TS order (e.g.
// trigger fires published after an action-queue backlog), so stopping at
// q.Limit in ID order could skip events behind the cursor.
func (s EventSource) Fetch(ctx context.Context, q Query) ([]Item, error) {
	var out []Item
	eq := events.Query{From: q.From, To: q.To, Limit: 1000, Desc: q.Desc}
	for pages := 0; pages < 20; pages++ {
		page, err := s.Store.Query(ctx, eq)
		if err != nil {
			return nil, err
		}
		for _, ev := range page.Items {
			if !anyMatch(q.SessionIDs, ev.SessionID) || !anyMatch(q.DeviceIDs, ev.DeviceID) {
				continue
			}
			excluded := false
			for _, c := range s.ExcludeCategories {
				if c == ev.Category {
					excluded = true
				}
			}
			if excluded {
				continue
			}
			out = append(out, Item{TS: ev.TS, ID: ev.ID, Title: ev.Type, Text: ev.Message, Severity: ev.Severity,
				SessionID: ev.SessionID, AdapterID: ev.AdapterID, DeviceID: ev.DeviceID,
				Data: map[string]any{"category": ev.Category, "source": ev.Source}})
		}
		if page.NextCursor == "" {
			break
		}
		eq.Cursor = page.NextCursor
	}
	sort.SliceStable(out, func(i, j int) bool {
		if q.Desc {
			return less(out[j], out[i])
		}
		return less(out[i], out[j])
	})
	if q.Limit > 0 && len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out, nil
}

// BookmarkLister lists bookmarks across sessions in a time range.
type BookmarkLister interface {
	ListBookmarks(ctx context.Context, from, to time.Time, sessionIDs []string, limit int) ([]contracts.Bookmark, error)
}

// BookmarkSource adapts a BookmarkLister.
type BookmarkSource struct{ Lister BookmarkLister }

func (BookmarkSource) Kind() Kind { return KindBookmark }

func (s BookmarkSource) Fetch(ctx context.Context, q Query) ([]Item, error) {
	bms, err := s.Lister.ListBookmarks(ctx, q.From, q.To, q.SessionIDs, q.Limit)
	if err != nil {
		return nil, err
	}
	out := make([]Item, 0, len(bms))
	for _, b := range bms {
		if !anyMatch(q.SessionIDs, b.SessionID) {
			continue
		}
		out = append(out, Item{TS: b.TS.UTC(), ID: b.ID, Title: "bookmark", Text: b.Comment, SessionID: b.SessionID,
			AdapterID: b.AdapterID, Data: map[string]any{"created_by": b.CreatedBy}})
	}
	return out, nil
}

// SyslogQuerier reads stored syslog messages (implemented by the syslog server).
type SyslogQuerier interface {
	QuerySyslog(ctx context.Context, from, to time.Time, hosts []string, desc bool, limit int) ([]StoredSyslog, error)
}

// StoredSyslog is a stored syslog message with its storage ID.
type StoredSyslog struct {
	ID string `json:"id"`
	trigger.SyslogMessage
}

// SyslogSource adapts a SyslogQuerier.
type SyslogSource struct{ Querier SyslogQuerier }

func (SyslogSource) Kind() Kind { return KindSyslog }

var syslogSev = []string{"critical", "critical", "critical", "error", "warning", "notice", "info", "debug"}

func (s SyslogSource) Fetch(ctx context.Context, q Query) ([]Item, error) {
	msgs, err := s.Querier.QuerySyslog(ctx, q.From, q.To, q.Hosts, q.Desc, q.Limit)
	if err != nil {
		return nil, err
	}
	out := make([]Item, 0, len(msgs))
	for _, m := range msgs {
		if !anyMatch(q.Hosts, m.Host) {
			continue
		}
		sev := "info"
		if m.Severity >= 0 && m.Severity < len(syslogSev) {
			sev = syslogSev[m.Severity]
		}
		title := m.Host
		if m.App != "" {
			title += " " + m.App
		}
		out = append(out, Item{TS: m.TS.UTC(), ID: m.ID, Title: title, Text: m.Msg, Severity: sev, Host: m.Host,
			Data: map[string]any{"facility": m.Facility, "syslog_severity": m.Severity}})
	}
	return out, nil
}

// ConsoleLine is a summarised console line (e.g. derived from session logs).
type ConsoleLine struct {
	ID        string    `json:"id"` // stable, e.g. "<session>:<seq>"
	TS        time.Time `json:"ts"`
	SessionID string    `json:"session_id"`
	AdapterID string    `json:"adapter_id,omitempty"`
	Dir       string    `json:"dir"` // rx | tx
	Text      string    `json:"text"`
}

// ConsoleSummarizer returns console lines in a range (implemented on top
// of the broker log reader; lines should be ANSI-stripped and bounded).
type ConsoleSummarizer interface {
	ConsoleLines(ctx context.Context, from, to time.Time, sessionIDs []string, desc bool, limit int) ([]ConsoleLine, error)
}

// ConsoleSource adapts a ConsoleSummarizer.
type ConsoleSource struct{ Summarizer ConsoleSummarizer }

func (ConsoleSource) Kind() Kind { return KindConsole }

func (s ConsoleSource) Fetch(ctx context.Context, q Query) ([]Item, error) {
	lines, err := s.Summarizer.ConsoleLines(ctx, q.From, q.To, q.SessionIDs, q.Desc, q.Limit)
	if err != nil {
		return nil, err
	}
	out := make([]Item, 0, len(lines))
	for _, l := range lines {
		if !anyMatch(q.SessionIDs, l.SessionID) {
			continue
		}
		text := l.Text
		if len(text) > 512 {
			text = text[:512] + "…"
		}
		out = append(out, Item{TS: l.TS.UTC(), ID: l.ID, Title: l.Dir, Text: text, SessionID: l.SessionID, AdapterID: l.AdapterID})
	}
	return out, nil
}
