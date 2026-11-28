// Package logsearch searches stored console logs and live session buffers
// (§20) with plain text or RE2 regular expressions and built-in presets.
//
// Logs are streamed record by record (never loaded whole), assembled into
// ANSI-stripped lines and matched line by line. Every query is bounded: a
// per-query deadline, a cap on scanned bytes, sessions and results, and a
// Limiter allowing one search per client and two globally. Results carry an
// opaque cursor to continue where the previous page stopped.
package logsearch

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/logsearch/textline"
	"github.com/perrosenlind/consoleserver/internal/app/replay/cslseek"
	"github.com/perrosenlind/consoleserver/internal/broker/logwriter"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Scope selects what is searched. Stored logs are searched unless only
// LiveSessions is set.
type Scope struct {
	LiveSessions []string  `json:"live_sessions,omitempty"`
	SessionIDs   []string  `json:"session_ids,omitempty"`
	OwnerKeys    []string  `json:"owner_keys,omitempty"`
	AdapterIDs   []string  `json:"adapter_ids,omitempty"`
	DeviceIDs    []string  `json:"device_ids,omitempty"`
	Since        time.Time `json:"since,omitzero"`
	Until        time.Time `json:"until,omitzero"`
}

func (s Scope) searchStored() bool {
	return len(s.LiveSessions) == 0 || len(s.SessionIDs)+len(s.OwnerKeys)+len(s.AdapterIDs)+len(s.DeviceIDs) > 0 ||
		!s.Since.IsZero() || !s.Until.IsZero()
}

// Query is a search request (POST /api/v1/search).
type Query struct {
	Scope           Scope              `json:"scope"`
	Query           string             `json:"query,omitempty"`
	Regex           bool               `json:"regex,omitempty"`
	CaseInsensitive bool               `json:"case_insensitive,omitempty"`
	Presets         []string           `json:"presets,omitempty"`
	Context         int                `json:"context,omitempty"`     // lines before and after each hit
	MaxResults      int                `json:"max_results,omitempty"` // default Limits.DefaultResults
	IncludeTX       bool               `json:"include_tx,omitempty"`  // also search TX lines
	Timeout         contracts.Duration `json:"timeout,omitempty"`     // default Limits.DefaultTimeout
	Cursor          string             `json:"cursor,omitempty"`
}

// HitContext holds the lines around a hit.
type HitContext struct {
	Before []string `json:"before"`
	After  []string `json:"after"`
}

// Hit is one matching line.
type Hit struct {
	SessionID string              `json:"session_id"`
	OwnerKey  string              `json:"owner_key,omitempty"`
	AdapterID string              `json:"adapter_id,omitempty"`
	DeviceID  string              `json:"device_id,omitempty"`
	TS        time.Time           `json:"ts"`
	Dir       contracts.Direction `json:"dir"`
	Line      string              `json:"line"`
	Truncated bool                `json:"truncated,omitempty"` // Line was cut to Limits.MaxHitLine
	Spans     [][2]int            `json:"spans"`               // byte offsets into Line
	Context   *HitContext         `json:"context,omitempty"`
	Live      bool                `json:"live,omitempty"`
}

// Stop reasons.
const (
	ReasonMaxResults   = "max_results"
	ReasonDeadline     = "deadline"
	ReasonScanLimit    = "scan_limit"
	ReasonSessionLimit = "session_limit"
	ReasonCanceled     = "canceled"
)

// Stats describes the work done.
type Stats struct {
	SessionsScanned int   `json:"sessions_scanned"`
	SegmentsScanned int   `json:"segments_scanned"`
	BytesScanned    int64 `json:"bytes_scanned"`
	LinesScanned    int64 `json:"lines_scanned"`
	ElapsedMS       int64 `json:"elapsed_ms"`
}

// Result is a search response.
type Result struct {
	Hits       []Hit  `json:"hits"`
	NextCursor string `json:"next_cursor,omitempty"`
	Truncated  bool   `json:"truncated"`
	Reason     string `json:"reason,omitempty"`
	Stats      Stats  `json:"stats"`
}

// Limits bounds a search. Zero fields take defaults.
type Limits struct {
	DefaultResults int           // 200
	MaxResults     int           // 1000
	MaxContext     int           // 10
	DefaultTimeout time.Duration // 10s
	MaxTimeout     time.Duration // 30s
	MaxScanBytes   int64         // 512 MiB of record data per query
	MaxSessions    int           // 1000 sessions per query
	MaxLine        int           // 4096 bytes per assembled line
	MaxHitLine     int           // 1024 bytes of line text returned per hit/context line
	MaxLiveBytes   int           // 1 MiB read per live session
	MaxLiveSess    int           // 32 live sessions per query
}

func (l Limits) withDefaults() Limits {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&l.DefaultResults, 200)
	def(&l.MaxResults, 1000)
	def(&l.MaxContext, 10)
	def(&l.MaxSessions, 1000)
	def(&l.MaxLine, textline.DefaultMaxLine)
	def(&l.MaxHitLine, 1024)
	def(&l.MaxLiveBytes, 1<<20)
	def(&l.MaxLiveSess, 32)
	if l.DefaultTimeout <= 0 {
		l.DefaultTimeout = 10 * time.Second
	}
	if l.MaxTimeout <= 0 {
		l.MaxTimeout = 30 * time.Second
	}
	if l.MaxScanBytes <= 0 {
		l.MaxScanBytes = 512 << 20
	}
	return l
}

// Searcher runs searches over the logs directory and live sources.
type Searcher struct {
	Dir     string     // logs root (<state>/logs)
	Catalog Catalog    // nil: FSCatalog{Dir: Dir}
	Live    LiveSource // nil: live scope rejected
	Limits  Limits
	Limiter *Limiter // used by Run; nil: NewLimiter(2)
	Now     func() time.Time
}

func (s *Searcher) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// cursor is the opaque continuation token (base64url JSON).
type cursor struct {
	V   int    `json:"v"`
	Q   string `json:"q"`           // query hash
	Key string `json:"k,omitempty"` // owner key of the session in progress
	SID string `json:"s,omitempty"` // session id; empty = start of stored logs
	TS  int64  `json:"t,omitempty"` // start ts of the last consumed line
	Ord int    `json:"o,omitempty"` // ordinal of that line among lines starting at TS
}

func queryHash(q Query) string {
	q.Cursor, q.Timeout, q.MaxResults, q.Context = "", 0, 0, 0
	b, _ := json.Marshal(q)
	h := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(h[:9])
}

func encodeCursor(c cursor) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(s, qh string) (cursor, error) {
	var c cursor
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) > 4096 || json.Unmarshal(b, &c) != nil || c.V != 1 {
		return c, contracts.Errf(contracts.ErrInvalid, "malformed cursor")
	}
	if c.Q != qh {
		return c, contracts.Errf(contracts.ErrInvalid, "cursor belongs to a different query")
	}
	return c, nil
}

// linePos identifies a line within a session: the ts of the record that
// completed it and its ordinal among lines completed by records with that ts
// (1-based). Completion order is monotonic even when RX and TX lines
// interleave, and a line completed at ts T can only straddle the seek point
// if it is the first one completed at T, which keeps positions stable when a
// later page seeks to just before T. (Lines longer than MaxLine are split by
// size, so their chunk boundaries may differ after a resume.)
type linePos struct {
	ts  int64
	ord int
}

func (a linePos) after(b linePos) bool { return a.ts > b.ts || a.ts == b.ts && a.ord > b.ord }

// run is the state of one Search call.
type run struct {
	s       *Searcher
	lim     Limits
	q       Query
	m       *matcher
	max     int
	ctx     int
	res     *Result
	stop    string // non-empty once the search must stop
	pending []*Hit // hits waiting for after-context
	need    []int  // remaining after-context lines per pending hit
	nHits   int    // final + pending
	lastHit linePos
	lastPos linePos
	before  []string // ring of previous lines (oldest first)
}

func (r *run) trim(s string) (string, bool) {
	if len(s) <= r.lim.MaxHitLine {
		return s, false
	}
	return s[:r.lim.MaxHitLine], true
}

// line processes one assembled line. info is the session it belongs to.
func (r *run) line(info SessionInfo, live bool, dir contracts.Direction, l textline.Line, pos linePos) {
	r.res.Stats.LinesScanned++
	text, _ := r.trim(l.Text)
	// Feed after-context of pending hits.
	if len(r.pending) > 0 {
		for i := range r.pending {
			if r.need[i] > 0 {
				r.pending[i].Context.After = append(r.pending[i].Context.After, text)
				r.need[i]--
			}
		}
		r.flushReady()
	}
	if r.nHits < r.max {
		if spans := r.m.match(l.Text); spans != nil {
			line, cut := r.trim(l.Text)
			kept := spans[:0]
			for _, sp := range spans {
				if sp[0] >= len(line) {
					break
				}
				if sp[1] > len(line) {
					sp[1] = len(line)
				}
				kept = append(kept, sp)
			}
			h := &Hit{SessionID: info.SessionID, OwnerKey: info.OwnerKey, AdapterID: info.AdapterID,
				DeviceID: info.DeviceID, TS: time.Unix(0, l.TS).UTC(), Dir: dir, Line: line,
				Truncated: cut, Spans: kept, Live: live}
			if r.ctx > 0 {
				h.Context = &HitContext{Before: append([]string{}, r.before...), After: []string{}}
			}
			r.pending = append(r.pending, h)
			r.need = append(r.need, r.ctx)
			r.nHits++
			r.lastHit = pos
			r.flushReady()
		}
	}
	if r.ctx > 0 {
		if len(r.before) >= r.ctx {
			copy(r.before, r.before[1:])
			r.before = r.before[:len(r.before)-1]
		}
		r.before = append(r.before, text)
	}
	r.lastPos = pos
	if r.nHits >= r.max && len(r.pending) == 0 {
		r.stop = ReasonMaxResults
	}
}

// flushReady moves hits whose after-context is complete to the result.
func (r *run) flushReady() {
	i := 0
	for i < len(r.pending) && r.need[i] == 0 {
		r.res.Hits = append(r.res.Hits, *r.pending[i])
		i++
	}
	r.pending, r.need = r.pending[i:], r.need[i:]
}

// endSession finalizes pending hits with whatever context they have.
func (r *run) endSession() {
	for _, h := range r.pending {
		r.res.Hits = append(r.res.Hits, *h)
	}
	r.pending, r.need, r.before = nil, nil, r.before[:0]
}

// Search runs q. It does not apply the Limiter (see Run).
func (s *Searcher) Search(ctx context.Context, q Query) (Result, error) {
	lim := s.Limits.withDefaults()
	start := s.now()
	res := Result{Hits: []Hit{}}
	m, err := newMatcher(q.Query, q.Regex, q.CaseInsensitive, q.Presets)
	if err != nil {
		return res, err
	}
	if q.Context < 0 || q.Context > lim.MaxContext {
		return res, contracts.Errf(contracts.ErrInvalid, "context out of range")
	}
	if q.MaxResults < 0 || q.MaxResults > lim.MaxResults {
		return res, contracts.Errf(contracts.ErrInvalid, "max_results out of range")
	}
	if !q.Scope.Since.IsZero() && !q.Scope.Until.IsZero() && q.Scope.Until.Before(q.Scope.Since) {
		return res, contracts.Errf(contracts.ErrInvalid, "until must not be before since")
	}
	if len(q.Scope.LiveSessions) > lim.MaxLiveSess {
		return res, contracts.Errf(contracts.ErrInvalid, "too many live sessions")
	}
	if len(q.Scope.LiveSessions) > 0 && s.Live == nil {
		return res, contracts.Errf(contracts.ErrUnavailable, "live search not available")
	}
	timeout := time.Duration(q.Timeout)
	if timeout <= 0 {
		timeout = lim.DefaultTimeout
	}
	if timeout > lim.MaxTimeout {
		timeout = lim.MaxTimeout
	}
	qh := queryHash(q)
	var cur cursor
	resuming := q.Cursor != ""
	if resuming {
		if cur, err = decodeCursor(q.Cursor, qh); err != nil {
			return res, err
		}
	}
	max := q.MaxResults
	if max == 0 {
		max = lim.DefaultResults
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	r := &run{s: s, lim: lim, q: q, m: m, max: max, ctx: q.Context, res: &res}

	if !resuming {
		for _, id := range q.Scope.LiveSessions {
			if r.stop != "" {
				break
			}
			if err := r.searchLive(ctx, id); err != nil {
				return res, err
			}
		}
		if r.stop != "" {
			// Live results filled the page; continue with stored logs.
			if q.Scope.searchStored() {
				res.NextCursor = encodeCursor(cursor{V: 1, Q: qh})
			}
			return finish(r, start), nil
		}
	}
	if q.Scope.searchStored() {
		if err := r.searchStored(ctx, cur, qh); err != nil {
			return res, err
		}
	}
	return finish(r, start), nil
}

func finish(r *run, start time.Time) Result {
	r.endSession()
	r.res.Truncated = r.stop != ""
	r.res.Reason = r.stop
	r.res.Stats.ElapsedMS = r.s.now().Sub(start).Milliseconds()
	return *r.res
}

func (r *run) ctxStop(ctx context.Context) bool {
	if err := ctx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			r.stop = ReasonDeadline
		} else {
			r.stop = ReasonCanceled
		}
		return true
	}
	return false
}

func (r *run) searchLive(ctx context.Context, id string) error {
	frames, err := r.s.Live.ReadLive(ctx, id, r.lim.MaxLiveBytes)
	if err != nil {
		if r.ctxStop(ctx) {
			return nil
		}
		return err
	}
	info := SessionInfo{SessionID: id}
	r.res.Stats.SessionsScanned++
	f := r.newFeeder(info, true, linePos{})
	for _, fr := range frames {
		if r.stop != "" {
			break
		}
		f.record(fr.TS, fr.Dir, fr.Source, fr.Data)
	}
	f.flush()
	r.endSession()
	return nil
}

// feeder assembles RX (and optionally TX) bytes of one session into lines.
type feeder struct {
	r      *run
	info   SessionInfo
	live   bool
	rx     *textline.Assembler
	tx     *textline.Assembler
	pos    linePos
	curTS  int64   // ts of the record being fed
	skipTo linePos // lines at or before this position are skipped (resume)
}

func (r *run) newFeeder(info SessionInfo, live bool, skipTo linePos) *feeder {
	f := &feeder{r: r, info: info, live: live, rx: textline.NewAssembler(r.lim.MaxLine), skipTo: skipTo}
	if r.q.IncludeTX {
		f.tx = textline.NewAssembler(r.lim.MaxLine)
	}
	return f
}

func (f *feeder) emit(dir contracts.Direction) func(textline.Line) {
	return func(l textline.Line) {
		if f.r.stop != "" {
			return
		}
		if f.curTS == f.pos.ts {
			f.pos.ord++
		} else {
			f.pos = linePos{ts: f.curTS, ord: 1}
		}
		if !f.pos.after(f.skipTo) {
			return
		}
		f.r.line(f.info, f.live, dir, l, f.pos)
	}
}

func (f *feeder) record(ts int64, dir contracts.Direction, src contracts.Source, data []byte) {
	f.r.res.Stats.BytesScanned += int64(len(data))
	f.curTS = ts
	switch dir {
	case contracts.DirRX:
		f.rx.Feed(ts, data, f.emit(contracts.DirRX))
	case contracts.DirTX:
		if f.tx != nil {
			f.tx.Feed(ts, data, f.emit(contracts.DirTX))
			f.tx.Flush(f.emit(contracts.DirTX)) // one TX record = one input line
		}
	case contracts.DirEvent:
		// Gaps break line continuity (§92): drop the partial line.
		f.rx.Reset()
	}
}

func (f *feeder) flush() { f.rx.Flush(f.emit(contracts.DirRX)) }

func (r *run) searchStored(ctx context.Context, cur cursor, qh string) error {
	cat := r.s.Catalog
	if cat == nil {
		cat = FSCatalog{Dir: r.s.Dir}
	}
	sc := r.q.Scope
	sessions, catTrunc, err := cat.Sessions(ctx, Filter{
		SessionIDs: sc.SessionIDs, OwnerKeys: sc.OwnerKeys, AdapterIDs: sc.AdapterIDs, DeviceIDs: sc.DeviceIDs,
		Since: sc.Since, Until: sc.Until,
	})
	if err != nil {
		if r.ctxStop(ctx) {
			return nil
		}
		return err
	}
	startIdx := 0
	var skip linePos
	if cur.SID != "" {
		startIdx = slices.IndexFunc(sessions, func(s SessionInfo) bool { return s.SessionID == cur.SID && s.OwnerKey == cur.Key })
		if startIdx < 0 {
			return contracts.Errf(contracts.ErrInvalid, "cursor session no longer available")
		}
		skip = linePos{ts: cur.TS, ord: cur.Ord}
	}
	rng := cslseek.RangeOf(sc.Since, sc.Until)
	scanned := 0
	for i := startIdx; i < len(sessions); i++ {
		info := sessions[i]
		if scanned >= r.lim.MaxSessions {
			r.stop = ReasonSessionLimit
			r.res.NextCursor = encodeCursor(cursor{V: 1, Q: qh, Key: info.OwnerKey, SID: info.SessionID})
			return nil
		}
		scanned++
		sk := linePos{}
		if i == startIdx {
			sk = skip
		}
		done, err := r.searchSession(ctx, info, rng, sk)
		if err != nil {
			return err
		}
		if !done {
			// Stopped inside this session: resume after the last consumed line.
			pos := r.lastPos
			if r.stop == ReasonMaxResults {
				pos = r.lastHit
			}
			if r.stop != ReasonCanceled {
				r.res.NextCursor = encodeCursor(cursor{V: 1, Q: qh, Key: info.OwnerKey, SID: info.SessionID, TS: pos.ts, Ord: pos.ord})
			}
			return nil
		}
	}
	if catTrunc && r.stop == "" {
		r.stop = ReasonSessionLimit
	}
	return nil
}

var errHalt = errors.New("halt")

// searchSession scans one stored session. done is false when the search
// stopped before the end of the session.
func (r *run) searchSession(ctx context.Context, info SessionInfo, rng cslseek.Range, skip linePos) (bool, error) {
	r.res.Stats.SessionsScanned++
	segRange := rng
	var seek int64
	if skip.ts != 0 {
		// Seek strictly before the cursor line so the line straddling the
		// seek point is assembled as on the previous page.
		seek = skip.ts - 1
		if segRange.From == 0 || seek > segRange.From {
			segRange.From = seek
		}
	}
	segs, err := cslseek.Segments(r.s.Dir, info.OwnerKey, info.SessionID, segRange)
	if err != nil {
		var ce *contracts.Error
		if errors.As(err, &ce) && ce.Code == contracts.ErrNotFound {
			return true, nil // purged between listing and scanning
		}
		return false, err
	}
	r.lastPos = skip
	r.lastHit = skip
	f := r.newFeeder(info, false, skip)
	for _, seg := range segs {
		r.res.Stats.SegmentsScanned++
		err := cslseek.ScanSeek(ctx, seg, seek, rng, func(rec logwriter.Record) error {
			if r.res.Stats.BytesScanned >= r.lim.MaxScanBytes {
				r.stop = ReasonScanLimit
				return errHalt
			}
			f.record(rec.TS, rec.Dir, rec.Source, rec.Data)
			if r.stop != "" {
				return errHalt
			}
			return nil
		})
		seek = 0
		if err != nil && err != errHalt {
			if r.ctxStop(ctx) {
				return false, nil
			}
			return false, err
		}
		if r.stop != "" {
			return false, nil
		}
		if r.ctxStop(ctx) {
			return false, nil
		}
	}
	f.flush()
	r.endSession()
	// A stop while flushing the last line still resumes in this session:
	// lines consumed only as after-context must be matched on the next page.
	return r.stop == "", nil
}
