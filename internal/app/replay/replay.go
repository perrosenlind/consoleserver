// Package replay produces session replay data (§19) and range exports
// (§17, §18) from stored session logs (.csl + .idx).
//
// It offers replay metadata (start, end, duration, size, bookmarks), a
// seekable JSON frame API that uses the .idx for O(log n) seeking, an
// asciicast v2 export, and text/raw/csl/asciicast exports bounded by a
// time range or by two bookmarks. Files are streamed, never loaded whole.
package replay

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/replay/cslseek"
	"github.com/perrosenlind/consoleserver/internal/broker/logwriter"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// BookmarkLister lists a session's bookmarks (§18), e.g. backed by the app's
// bookmark repository.
type BookmarkLister interface {
	ListBookmarks(ctx context.Context, sessionID string) ([]contracts.Bookmark, error)
}

// LogKeyResolver maps a session id to its log owner key (ADR-015), e.g. from
// the session_history table.
type LogKeyResolver interface {
	LogKey(ctx context.Context, sessionID string) (string, error)
}

// FSResolver resolves owner keys by looking for the session's files.
type FSResolver struct{ Dir string }

// LogKey implements LogKeyResolver.
func (r FSResolver) LogKey(_ context.Context, sessionID string) (string, error) {
	return cslseek.FindLogKey(r.Dir, sessionID, 0)
}

// Limits bounds replay requests. Zero fields take defaults.
type Limits struct {
	DefaultFrameBytes int // 64 KiB per frames page
	MaxFrameBytes     int // 1 MiB per frames page
	MaxFrames         int // 4096 frames per page
	MaxBookmarks      int // 1000 bookmarks overlaid
}

func (l Limits) withDefaults() Limits {
	if l.DefaultFrameBytes <= 0 {
		l.DefaultFrameBytes = 64 << 10
	}
	if l.MaxFrameBytes <= 0 {
		l.MaxFrameBytes = 1 << 20
	}
	if l.MaxFrames <= 0 {
		l.MaxFrames = 4096
	}
	if l.MaxBookmarks <= 0 {
		l.MaxBookmarks = 1000
	}
	return l
}

// Store serves replay data from the logs directory.
type Store struct {
	Dir       string         // logs root (<state>/logs)
	Resolver  LogKeyResolver // nil: FSResolver{Dir}
	Bookmarks BookmarkLister // nil: no bookmarks
	Limits    Limits
}

func (s *Store) resolve(ctx context.Context, sessionID string) (string, error) {
	if sessionID == "" {
		return "", contracts.Errf(contracts.ErrInvalid, "session id required")
	}
	r := s.Resolver
	if r == nil {
		r = FSResolver{Dir: s.Dir}
	}
	return r.LogKey(ctx, sessionID)
}

// BookmarkMark is a bookmark positioned on the replay timeline.
type BookmarkMark struct {
	contracts.Bookmark
	OffsetMS int64 `json:"offset_ms"` // relative to Metadata.Start
}

// Metadata describes a session recording.
type Metadata struct {
	SessionID  string         `json:"session_id"`
	OwnerKey   string         `json:"owner_key"`
	Start      time.Time      `json:"start,omitzero"`
	End        time.Time      `json:"end,omitzero"`
	DurationMS int64          `json:"duration_ms"`
	SizeBytes  int64          `json:"size_bytes"`
	Segments   int            `json:"segments"`
	Bookmarks  []BookmarkMark `json:"bookmarks"`
}

type session struct {
	key   string
	segs  []cslseek.Segment
	start int64 // first record ts (0 = empty)
}

func (s *Store) open(ctx context.Context, sessionID string) (session, error) {
	key, err := s.resolve(ctx, sessionID)
	if err != nil {
		return session{}, err
	}
	segs, err := cslseek.Segments(s.Dir, key, sessionID, cslseek.Range{})
	if err != nil {
		return session{}, err
	}
	ss := session{key: key, segs: segs}
	for _, seg := range segs {
		if ts, ok := cslseek.FirstTS(ctx, seg); ok {
			ss.start = ts
			break
		}
	}
	return ss, nil
}

func (s *Store) bookmarks(ctx context.Context, sessionID string) ([]contracts.Bookmark, error) {
	if s.Bookmarks == nil {
		return nil, nil
	}
	bms, err := s.Bookmarks.ListBookmarks(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	lim := s.Limits.withDefaults()
	out := make([]contracts.Bookmark, 0, len(bms))
	for _, b := range bms {
		if b.SessionID == "" || b.SessionID == sessionID {
			out = append(out, b)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS.Before(out[j].TS) })
	if len(out) > lim.MaxBookmarks {
		out = out[:lim.MaxBookmarks]
	}
	return out, nil
}

// Meta returns the recording metadata. End is found by decoding only the
// tail of the last segment (from its last index entry).
func (s *Store) Meta(ctx context.Context, sessionID string) (Metadata, error) {
	ss, err := s.open(ctx, sessionID)
	if err != nil {
		return Metadata{}, err
	}
	md := Metadata{SessionID: sessionID, OwnerKey: ss.key, Segments: len(ss.segs), Bookmarks: []BookmarkMark{}}
	for _, seg := range ss.segs {
		md.SizeBytes += seg.Size
	}
	if ss.start != 0 {
		md.Start = time.Unix(0, ss.start).UTC()
		for i := len(ss.segs) - 1; i >= 0; i-- {
			if ts, ok := cslseek.LastTS(ctx, ss.segs[i]); ok {
				md.End = time.Unix(0, ts).UTC()
				break
			}
		}
		md.DurationMS = md.End.Sub(md.Start).Milliseconds()
	}
	bms, err := s.bookmarks(ctx, sessionID)
	if err != nil {
		return Metadata{}, err
	}
	for _, b := range bms {
		m := BookmarkMark{Bookmark: b}
		if ss.start != 0 {
			m.OffsetMS = b.TS.Sub(md.Start).Milliseconds()
		}
		md.Bookmarks = append(md.Bookmarks, m)
	}
	return md, nil
}

// FramesRequest selects a page of replay frames.
type FramesRequest struct {
	FromMS        int64  // offset from the recording start; ignored with Cursor
	ToMS          int64  // optional end offset (0 = open)
	Cursor        string // continuation from a previous page
	MaxBytes      int    // payload bytes per page (0 = default)
	IncludeTX     bool   // include TX frames
	IncludeEvents bool   // include event frames (gap, bookmark, settings ...)
}

// Frame is one replay frame. Data is base64 in JSON (raw terminal bytes,
// which may split UTF-8 sequences across frames).
type Frame struct {
	TMS    float64                 `json:"t_ms"` // offset from the recording start
	Dir    contracts.Direction     `json:"dir"`
	Source contracts.Source        `json:"source,omitempty"`
	Data   []byte                  `json:"data,omitempty"`
	Event  *contracts.SessionEvent `json:"event,omitempty"`
}

// FramesPage is one page of frames.
type FramesPage struct {
	SessionID  string    `json:"session_id"`
	Start      time.Time `json:"start,omitzero"`
	Frames     []Frame   `json:"frames"`
	Bytes      int       `json:"bytes"`
	NextCursor string    `json:"next_cursor,omitempty"`
	// EOF is true when the page reached the end of the recording (or ToMS).
	// NextCursor is still set so a client can poll a growing recording.
	EOF bool `json:"eof"`
}

type frameCursor struct {
	V   int   `json:"v"`
	TS  int64 `json:"t"` // ts of the last returned record
	Ord int   `json:"o"` // records with that ts already consumed
}

func encodeFrameCursor(c frameCursor) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeFrameCursor(s string) (frameCursor, error) {
	var c frameCursor
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) > 1024 || json.Unmarshal(b, &c) != nil || c.V != 1 || c.Ord < 1 {
		return c, contracts.Errf(contracts.ErrInvalid, "malformed cursor")
	}
	return c, nil
}

var errFull = errors.New("page full")

// Frames returns a page of frames starting at FromMS (or after Cursor).
// Seeking uses the .idx, so the cost of a page does not depend on how far
// into the recording it starts.
//
// Seeking to an offset does not reconstruct the terminal screen at that
// point; a player that needs the exact screen fast-forwards from 0 (without
// delays) or accepts a partially drawn screen until the next redraw.
func (s *Store) Frames(ctx context.Context, sessionID string, req FramesRequest) (FramesPage, error) {
	lim := s.Limits.withDefaults()
	if req.MaxBytes < 0 || req.MaxBytes > lim.MaxFrameBytes {
		return FramesPage{}, contracts.Errf(contracts.ErrInvalid, "max_bytes out of range")
	}
	if req.FromMS < 0 || req.ToMS < 0 || (req.ToMS != 0 && req.ToMS < req.FromMS) {
		return FramesPage{}, contracts.Errf(contracts.ErrInvalid, "invalid from_ms/to_ms")
	}
	maxBytes := req.MaxBytes
	if maxBytes == 0 {
		maxBytes = lim.DefaultFrameBytes
	}
	var cur frameCursor
	if req.Cursor != "" {
		var err error
		if cur, err = decodeFrameCursor(req.Cursor); err != nil {
			return FramesPage{}, err
		}
	}
	ss, err := s.open(ctx, sessionID)
	if err != nil {
		return FramesPage{}, err
	}
	page := FramesPage{SessionID: sessionID, Frames: []Frame{}}
	if ss.start == 0 {
		page.EOF = true
		return page, nil
	}
	page.Start = time.Unix(0, ss.start).UTC()
	var rng cslseek.Range
	var seek int64
	if req.Cursor != "" {
		rng.From, seek = cur.TS, cur.TS-1
	} else {
		rng.From = ss.start + req.FromMS*int64(time.Millisecond)
	}
	if req.ToMS != 0 {
		rng.To = ss.start + req.ToMS*int64(time.Millisecond)
	}
	last := frameCursor{V: 1, TS: cur.TS, Ord: cur.Ord}
	skipped := 0
	full := false
	segs, _ := cslseek.Segments(s.Dir, ss.key, sessionID, rng)
	for _, seg := range segs {
		err := cslseek.ScanSeek(ctx, seg, seek, rng, func(rec logwriter.Record) error {
			if req.Cursor != "" && rec.TS == cur.TS && skipped < cur.Ord {
				skipped++
				return nil
			}
			if len(page.Frames) >= lim.MaxFrames || (len(page.Frames) > 0 && page.Bytes+len(rec.Data) > maxBytes) {
				return errFull
			}
			if rec.TS == last.TS {
				last.Ord++
			} else {
				last = frameCursor{V: 1, TS: rec.TS, Ord: 1}
			}
			switch rec.Dir {
			case contracts.DirTX:
				if !req.IncludeTX {
					return nil
				}
			case contracts.DirEvent:
				if !req.IncludeEvents {
					return nil
				}
			}
			page.Frames = append(page.Frames, Frame{TMS: float64(rec.TS-ss.start) / 1e6, Dir: rec.Dir,
				Source: rec.Source, Data: rec.Data, Event: rec.Event})
			page.Bytes += len(rec.Data)
			return nil
		})
		seek = 0
		if err == errFull {
			full = true
			break
		}
		if err != nil {
			return FramesPage{}, err
		}
	}
	page.EOF = !full
	if last.TS != 0 {
		page.NextCursor = encodeFrameCursor(last)
	} else if req.Cursor != "" {
		page.NextCursor = req.Cursor
	}
	return page, nil
}
