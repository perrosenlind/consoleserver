package replay

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/perrosenlind/consoleserver/internal/app/logsearch/textline"
	"github.com/perrosenlind/consoleserver/internal/app/replay/cslseek"
	"github.com/perrosenlind/consoleserver/internal/broker/logwriter"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// AsciicastOptions controls the asciicast v2 export.
type AsciicastOptions struct {
	From, To time.Time // zero = open
	// IncludeTX writes TX as "i" (input) events. Default: RX only.
	IncludeTX bool
	// Markers writes bookmarks and session events (gap, settings, ...) as
	// "m" (marker) events.
	Markers bool
	Width   int    // terminal columns (default 80; the log does not record size)
	Height  int    // terminal rows (default 24)
	Title   string // optional
}

type castHeader struct {
	Version   int               `json:"version"`
	Width     int               `json:"width"`
	Height    int               `json:"height"`
	Timestamp int64             `json:"timestamp"`
	Title     string            `json:"title,omitempty"`
	Env       map[string]string `json:"env"`
}

// utf8Carry holds back an incomplete trailing UTF-8 sequence so a
// multi-byte character split across records is emitted whole.
type utf8Carry struct{ pend []byte }

// take returns the valid text of pend+b up to the last complete rune
// boundary, keeping an incomplete tail (at most 3 bytes) for later.
func (c *utf8Carry) take(b []byte) string {
	data := append(c.pend, b...)
	cut := len(data)
	for i := len(data) - 1; i >= 0 && i >= len(data)-3; i-- {
		x := data[i]
		if x < 0x80 {
			break
		}
		if x >= 0xC0 { // lead byte
			if !utf8.FullRune(data[i:]) {
				cut = i
			}
			break
		}
	}
	out := strings.ToValidUTF8(string(data[:cut]), "�")
	c.pend = append(c.pend[:0:0], data[cut:]...)
	return out
}

// flush returns any held-back bytes (as replacement characters).
func (c *utf8Carry) flush() string {
	s := strings.ToValidUTF8(string(c.pend), "�")
	c.pend = nil
	return s
}

type castWriter struct {
	bw    *bufio.Writer
	start int64
	last  float64
}

func (w *castWriter) event(ts int64, code, data string) error {
	if data == "" && code != "m" {
		return nil
	}
	t := float64(ts-w.start) / 1e9
	if t < w.last { // asciicast requires non-decreasing times
		t = w.last
	}
	if t < 0 {
		t = 0
	}
	w.last = t
	s, _ := json.Marshal(data)
	w.bw.WriteByte('[')
	w.bw.WriteString(strconv.FormatFloat(t, 'f', 6, 64))
	w.bw.WriteString(`, "` + code + `", `)
	w.bw.Write(s)
	_, err := w.bw.WriteString("]\n")
	return err
}

// WriteAsciicast writes the session (or a time range of it) as asciicast v2
// (https://docs.asciinema.org/manual/asciicast/v2/): RX as "o" events,
// optionally TX as "i" and bookmarks/events as "m" markers. Times are
// relative to From, or to the first record when From is zero.
func (s *Store) WriteAsciicast(ctx context.Context, w io.Writer, sessionID string, o AsciicastOptions) error {
	if o.Width < 0 || o.Height < 0 || o.Width > 10000 || o.Height > 10000 {
		return contracts.Errf(contracts.ErrInvalid, "invalid terminal size")
	}
	if o.Width == 0 {
		o.Width = 80
	}
	if o.Height == 0 {
		o.Height = 24
	}
	ss, err := s.open(ctx, sessionID)
	if err != nil {
		return err
	}
	var bms []contracts.Bookmark
	if o.Markers {
		if bms, err = s.bookmarks(ctx, sessionID); err != nil {
			return err
		}
	}
	rng := cslseek.RangeOf(o.From, o.To)
	start := rng.From
	if start == 0 || start < ss.start {
		start = ss.start
	}
	if start == 0 {
		start = time.Now().UnixNano() // empty recording
	}
	title := o.Title
	if title == "" {
		title = "session " + sessionID
	}
	cw := &castWriter{bw: bufio.NewWriterSize(w, 32<<10), start: start}
	hdr, _ := json.Marshal(castHeader{Version: 2, Width: o.Width, Height: o.Height,
		Timestamp: time.Unix(0, start).Unix(), Title: title, Env: map[string]string{"TERM": "xterm-256color"}})
	cw.bw.Write(hdr)
	cw.bw.WriteByte('\n')

	var outC, inC utf8Carry
	bi := 0
	inRange := func(ts time.Time) bool {
		return (o.From.IsZero() || !ts.Before(o.From)) && (o.To.IsZero() || !ts.After(o.To))
	}
	markUntil := func(ts int64) error {
		for ; bi < len(bms) && bms[bi].TS.UnixNano() <= ts; bi++ {
			if inRange(bms[bi].TS) {
				label := "bookmark"
				if bms[bi].Comment != "" {
					label = bms[bi].Comment
				}
				if err := cw.event(bms[bi].TS.UnixNano(), "m", label); err != nil {
					return err
				}
			}
		}
		return nil
	}
	segs, _ := cslseek.Segments(s.Dir, ss.key, sessionID, rng)
	for _, seg := range segs {
		err := cslseek.Scan(ctx, seg, rng, func(rec logwriter.Record) error {
			if err := markUntil(rec.TS); err != nil {
				return err
			}
			switch rec.Dir {
			case contracts.DirRX:
				return cw.event(rec.TS, "o", outC.take(rec.Data))
			case contracts.DirTX:
				if o.IncludeTX {
					return cw.event(rec.TS, "i", inC.take(rec.Data))
				}
			case contracts.DirEvent:
				if o.Markers && rec.Event != nil && rec.Event.Type != contracts.EvBookmark {
					label := string(rec.Event.Type)
					if rec.Event.Message != "" {
						label += ": " + rec.Event.Message
					}
					return cw.event(rec.TS, "m", label)
				}
			}
			return nil
		})
		if err != nil {
			cw.bw.Flush()
			return err
		}
	}
	lastTS := start + int64(cw.last*1e9)
	cw.event(lastTS, "o", outC.flush())
	cw.event(lastTS, "i", inC.flush())
	if !o.To.IsZero() {
		if err := markUntil(o.To.UnixNano()); err != nil {
			return err
		}
	} else if err := markUntil(1<<63 - 1); err != nil {
		return err
	}
	return cw.bw.Flush()
}

// Export formats.
const (
	FormatText      = "text"
	FormatRaw       = "raw"
	FormatCSL       = "csl"
	FormatAsciicast = "asciicast"
)

// ContentType returns the MIME type and file extension for an export format.
func ContentType(format string) (ctype, ext string, ok bool) {
	switch format {
	case FormatText:
		return "text/plain; charset=utf-8", "txt", true
	case FormatRaw:
		return "application/octet-stream", "raw", true
	case FormatCSL:
		return "application/vnd.csd.csl", "csl", true
	case FormatAsciicast:
		return "application/x-asciicast", "cast", true
	}
	return "", "", false
}

// ExportRequest selects an export (§17). The range is From/To, or the span
// between two bookmarks (§18): FromBookmark/ToBookmark resolve to their
// timestamps (in either order). A single bookmark bounds one side.
type ExportRequest struct {
	Format        string
	From, To      time.Time
	FromBookmark  string
	ToBookmark    string
	Timestamps    bool           // text: prefix lines with timestamps
	Location      *time.Location // text: timestamp zone (default UTC)
	IncludeTX     bool           // text: TX lines; asciicast: "i" events
	IncludeEvents bool           // text: event lines; asciicast: markers
	KeepANSI      bool           // text: keep escape sequences (default: stripped)
	Width, Height int            // asciicast terminal size
}

// ResolveRange returns the effective time range of req.
func (s *Store) ResolveRange(ctx context.Context, sessionID string, req ExportRequest) (time.Time, time.Time, error) {
	from, to := req.From, req.To
	if req.FromBookmark == "" && req.ToBookmark == "" {
		if !from.IsZero() && !to.IsZero() && to.Before(from) {
			return from, to, contracts.Errf(contracts.ErrInvalid, "to must not be before from")
		}
		return from, to, nil
	}
	if s.Bookmarks == nil {
		return from, to, contracts.Errf(contracts.ErrUnavailable, "bookmarks not available")
	}
	bms, err := s.Bookmarks.ListBookmarks(ctx, sessionID)
	if err != nil {
		return from, to, err
	}
	find := func(id string) (time.Time, error) {
		for _, b := range bms {
			if b.ID == id && (b.SessionID == "" || b.SessionID == sessionID) {
				return b.TS.UTC(), nil
			}
		}
		return time.Time{}, contracts.Errf(contracts.ErrNotFound, "bookmark "+id+" not found in session")
	}
	if req.FromBookmark != "" {
		if !req.From.IsZero() {
			return from, to, contracts.Errf(contracts.ErrInvalid, "from and from_bookmark are exclusive")
		}
		if from, err = find(req.FromBookmark); err != nil {
			return from, to, err
		}
	}
	if req.ToBookmark != "" {
		if !req.To.IsZero() {
			return from, to, contracts.Errf(contracts.ErrInvalid, "to and to_bookmark are exclusive")
		}
		if to, err = find(req.ToBookmark); err != nil {
			return from, to, err
		}
	}
	if !from.IsZero() && !to.IsZero() && to.Before(from) {
		from, to = to, from
	}
	return from, to, nil
}

// Export writes the session range in req.Format to w. Errors that occur
// before the first byte is written (bad request, unknown session) are
// returned without writing anything.
func (s *Store) Export(ctx context.Context, w io.Writer, sessionID string, req ExportRequest) error {
	if _, _, ok := ContentType(req.Format); !ok {
		return contracts.Errf(contracts.ErrInvalid, "format must be text|raw|csl|asciicast")
	}
	from, to, err := s.ResolveRange(ctx, sessionID, req)
	if err != nil {
		return err
	}
	if req.Format == FormatAsciicast {
		return s.WriteAsciicast(ctx, w, sessionID, AsciicastOptions{From: from, To: to,
			IncludeTX: req.IncludeTX, Markers: req.IncludeEvents, Width: req.Width, Height: req.Height})
	}
	key, err := s.resolve(ctx, sessionID)
	if err != nil {
		return err
	}
	// Validate existence before writing (ExportText/Raw write nothing on
	// error, but a CSL export would otherwise emit a header).
	if _, err := cslseek.Segments(s.Dir, key, sessionID, cslseek.Range{}); err != nil {
		return err
	}
	switch req.Format {
	case FormatRaw:
		return logwriter.ExportRaw(w, s.Dir, key, sessionID, from, to)
	case FormatCSL:
		return logwriter.ExportCSL(w, s.Dir, key, sessionID, from, to)
	}
	out := w
	var sw *textline.StripWriter
	if !req.KeepANSI {
		sw = textline.NewStripWriter(w)
		out = sw
	}
	return logwriter.ExportText(out, s.Dir, key, sessionID, from, to, logwriter.TextOptions{
		Timestamps: req.Timestamps, Location: req.Location, IncludeTX: req.IncludeTX, IncludeEvents: req.IncludeEvents,
	})
}
