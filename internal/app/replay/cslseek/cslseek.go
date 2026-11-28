// Package cslseek locates and streams session log segments (.csl + .idx)
// written by internal/broker/logwriter, with O(log n) time seeking.
//
// It never loads a whole log file: records are decoded through a buffered
// reader starting at the offset found by a binary search of the sparse
// .idx (16-byte big-endian {ts_ns, offset} entries). Record decoding is
// delegated to logwriter.DecodeCSL so the on-disk format has one owner.
//
// Records within a segment are assumed to be in non-decreasing timestamp
// order (the broker stamps frames at ingest); both the index search and the
// early stop at the end of a time range rely on it, as logwriter does.
package cslseek

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/logwriter"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ErrStop may be returned by a Scan callback to stop early; Scan returns it
// unchanged so callers can also stop iterating further segments.
var ErrStop = errors.New("cslseek: stop")

const idxEntryLen = 16

// checkEvery is how many records are decoded between context checks.
const checkEvery = 256

// Segment is one .csl file of a session.
type Segment struct {
	Path string
	Day  time.Time // UTC day of the directory holding the file
	Size int64
}

// IdxPath returns the .idx path belonging to the segment.
func (s Segment) IdxPath() string { return strings.TrimSuffix(s.Path, ".csl") + ".idx" }

// Range is a closed time range in unix nanoseconds; a zero bound is open.
type Range struct {
	From int64
	To   int64
}

// RangeOf converts time bounds (zero = open) to a Range.
func RangeOf(from, to time.Time) Range {
	var r Range
	if !from.IsZero() {
		r.From = from.UnixNano()
	}
	if !to.IsZero() {
		r.To = to.UnixNano()
	}
	return r
}

func (r Range) dayOverlaps(day time.Time) bool {
	start := day.UnixNano()
	end := day.Add(24 * time.Hour).UnixNano()
	if r.From != 0 && end <= r.From {
		return false
	}
	if r.To != 0 && start > r.To {
		return false
	}
	return true
}

// ownerDir returns <dir>/<sanitized owner key>, using logwriter.Path so the
// sanitizing rule has a single owner.
func ownerDir(dir, logKey string) string {
	p := logwriter.Path(dir, logKey, "x", time.Unix(0, 0))
	return filepath.Dir(filepath.Dir(p))
}

func sessionFile(sessionID string) string {
	return filepath.Base(logwriter.Path("", "x", sessionID, time.Unix(0, 0)))
}

// Segments lists the session's .csl files whose day intersects r, sorted by
// day. It returns ErrNotFound when the session has no log file at all (an
// empty slice means "exists, but nothing in range").
func Segments(dir, logKey, sessionID string, r Range) ([]Segment, error) {
	base := ownerDir(dir, logKey)
	ents, err := os.ReadDir(base)
	if err != nil {
		return nil, contracts.Errf(contracts.ErrNotFound, "no logs for "+logKey)
	}
	name := sessionFile(sessionID)
	segs := []Segment{}
	exists := false
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		day, err := time.Parse(time.DateOnly, e.Name())
		if err != nil {
			continue
		}
		p := filepath.Join(base, e.Name(), name)
		st, err := os.Stat(p)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		exists = true
		if !r.dayOverlaps(day) {
			continue
		}
		segs = append(segs, Segment{Path: p, Day: day, Size: st.Size()})
	}
	if !exists {
		return nil, contracts.Errf(contracts.ErrNotFound, "no logs for session "+sessionID)
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i].Day.Before(segs[j].Day) })
	return segs, nil
}

// IdxSeek returns the byte offset of the last index entry with ts <= target,
// found by binary search with ReadAt (the index is never read whole). It
// returns len(logwriter.Magic) when there is no such entry or no index.
// A partially written trailing entry is ignored.
func IdxSeek(idxPath string, target int64) int64 {
	off := int64(len(logwriter.Magic))
	f, err := os.Open(idxPath)
	if err != nil {
		return off
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return off
	}
	n := int(st.Size() / idxEntryLen)
	var e [idxEntryLen]byte
	readErr := false
	entry := func(i int) (int64, int64) {
		if _, err := f.ReadAt(e[:], int64(i)*idxEntryLen); err != nil {
			readErr = true
			return 0, 0
		}
		return int64(binary.BigEndian.Uint64(e[:8])), int64(binary.BigEndian.Uint64(e[8:]))
	}
	// First entry whose ts > target.
	i := sort.Search(n, func(i int) bool {
		ts, _ := entry(i)
		return ts > target
	})
	if readErr || i == 0 {
		return off
	}
	_, o := entry(i - 1)
	if readErr || o < off {
		return off
	}
	return o
}

// lastIdxOffset returns the offset of the final index entry (or the header
// offset when there is no index).
func lastIdxOffset(idxPath string) int64 {
	off := int64(len(logwriter.Magic))
	f, err := os.Open(idxPath)
	if err != nil {
		return off
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() < idxEntryLen {
		return off
	}
	var e [idxEntryLen]byte
	if _, err := f.ReadAt(e[:], (st.Size()/idxEntryLen-1)*idxEntryLen); err != nil {
		return off
	}
	if o := int64(binary.BigEndian.Uint64(e[8:])); o >= off {
		return o
	}
	return off
}

// decodeFrom decodes the records of the .csl at path from byte offset off.
func decodeFrom(ctx context.Context, path string, off int64, fn func(logwriter.Record) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil || !logwriter.ValidMagic(magic[:]) {
		return nil // empty or foreign file: nothing to read
	}
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if off < int64(len(logwriter.Magic)) || off > st.Size() {
		off = int64(len(logwriter.Magic))
	}
	// Re-prefix the file's own magic (CSL1 or CSL2) so DecodeCSL accepts a
	// mid-file section. The section is open-ended so records appended
	// while reading are seen.
	r := io.MultiReader(strings.NewReader(string(magic[:])), io.NewSectionReader(f, off, 1<<62))
	n := 0
	return logwriter.DecodeCSL(r, func(rec logwriter.Record) error {
		n++
		if n%checkEvery == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		return fn(rec)
	})
}

// Scan calls fn for each record of seg with a timestamp inside r, in file
// order, starting at the index offset for r.From. It stops at the first
// record past r.To. A truncated trailing record ends the scan cleanly.
// The context is checked every few hundred records. Errors from fn
// (including ErrStop) are returned unchanged.
func Scan(ctx context.Context, seg Segment, r Range, fn func(logwriter.Record) error) error {
	return ScanSeek(ctx, seg, 0, r, fn)
}

// ScanSeek is Scan with an explicit seek point: decoding starts at the index
// offset for seek (0: r.From) while records before r.From are still
// skipped. Resumable readers seek slightly before a cursor so a line that
// straddles the cursor is assembled identically on every page.
func ScanSeek(ctx context.Context, seg Segment, seek int64, r Range, fn func(logwriter.Record) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if seek == 0 {
		seek = r.From
	}
	off := int64(len(logwriter.Magic))
	if seek != 0 {
		off = IdxSeek(seg.IdxPath(), seek)
	}
	err := decodeFrom(ctx, seg.Path, off, func(rec logwriter.Record) error {
		if r.From != 0 && rec.TS < r.From {
			return nil
		}
		if r.To != 0 && rec.TS > r.To {
			return errPastEnd
		}
		return fn(rec)
	})
	if err == errPastEnd {
		return nil
	}
	return err
}

var errPastEnd = errors.New("past end")

// FirstTS returns the timestamp of the segment's first record.
func FirstTS(ctx context.Context, seg Segment) (int64, bool) {
	var ts int64
	found := false
	_ = decodeFrom(ctx, seg.Path, int64(len(logwriter.Magic)), func(rec logwriter.Record) error {
		ts, found = rec.TS, true
		return ErrStop
	})
	return ts, found
}

// LastTS returns the largest timestamp in the segment's tail, decoding only
// from the last index entry to EOF.
func LastTS(ctx context.Context, seg Segment) (int64, bool) {
	var ts int64
	found := false
	_ = decodeFrom(ctx, seg.Path, lastIdxOffset(seg.IdxPath()), func(rec logwriter.Record) error {
		if !found || rec.TS > ts {
			ts, found = rec.TS, true
		}
		return nil
	})
	return ts, found
}

// SessionRef identifies one session's logs on disk.
type SessionRef struct {
	LogKey    string    // owner-key directory name (ADR-015)
	SessionID string    // session id from the file name
	FirstDay  time.Time // earliest day directory holding the session
	LastDay   time.Time // latest day directory holding the session
	Bytes     int64     // total .csl size
	Segments  int
}

// Sessions walks dir (<logs>/<owner-key>/<day>/<session>.csl) and returns
// the sessions with a segment on a day intersecting r, sorted by first day,
// owner key and session id. At most limit sessions are returned (limit <= 0:
// 10000); truncated reports that more existed. Dot-directories (such as
// .shadow) are skipped.
func Sessions(ctx context.Context, dir string, r Range, limit int) ([]SessionRef, bool, error) {
	if limit <= 0 {
		limit = 10000
	}
	owners, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []SessionRef{}, false, nil
		}
		return nil, false, err
	}
	type key struct{ owner, sid string }
	byKey := map[key]*SessionRef{}
	truncated := false
	for _, o := range owners {
		if !o.IsDir() || strings.HasPrefix(o.Name(), ".") {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		days, err := os.ReadDir(filepath.Join(dir, o.Name()))
		if err != nil {
			continue
		}
		for _, d := range days {
			day, err := time.Parse(time.DateOnly, d.Name())
			if !d.IsDir() || err != nil || !r.dayOverlaps(day) {
				continue
			}
			files, err := os.ReadDir(filepath.Join(dir, o.Name(), d.Name()))
			if err != nil {
				continue
			}
			for _, f := range files {
				name := f.Name()
				if f.IsDir() || !strings.HasSuffix(name, ".csl") {
					continue
				}
				k := key{o.Name(), strings.TrimSuffix(name, ".csl")}
				ref := byKey[k]
				if ref == nil {
					if len(byKey) >= limit {
						truncated = true
						continue
					}
					ref = &SessionRef{LogKey: k.owner, SessionID: k.sid, FirstDay: day, LastDay: day}
					byKey[k] = ref
				}
				if day.Before(ref.FirstDay) {
					ref.FirstDay = day
				}
				if day.After(ref.LastDay) {
					ref.LastDay = day
				}
				if info, err := f.Info(); err == nil {
					ref.Bytes += info.Size()
				}
				ref.Segments++
			}
		}
	}
	out := make([]SessionRef, 0, len(byKey))
	for _, v := range byKey {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if !a.FirstDay.Equal(b.FirstDay) {
			return a.FirstDay.Before(b.FirstDay)
		}
		if a.LogKey != b.LogKey {
			return a.LogKey < b.LogKey
		}
		return a.SessionID < b.SessionID
	})
	return out, truncated, nil
}

// FindLogKey returns the owner key whose directory holds a log file for the
// session. It checks at most maxOwners owner directories (<= 0: 10000).
func FindLogKey(dir, sessionID string, maxOwners int) (string, error) {
	if maxOwners <= 0 {
		maxOwners = 10000
	}
	owners, err := os.ReadDir(dir)
	if err != nil {
		return "", contracts.Errf(contracts.ErrNotFound, "no logs for session "+sessionID)
	}
	name := sessionFile(sessionID)
	checked := 0
	for _, o := range owners {
		if !o.IsDir() || strings.HasPrefix(o.Name(), ".") {
			continue
		}
		if checked++; checked > maxOwners {
			break
		}
		days, err := os.ReadDir(filepath.Join(dir, o.Name()))
		if err != nil {
			continue
		}
		for i := len(days) - 1; i >= 0; i-- { // newest first
			if _, err := os.Stat(filepath.Join(dir, o.Name(), days[i].Name(), name)); err == nil {
				return o.Name(), nil
			}
		}
	}
	return "", contracts.Errf(contracts.ErrNotFound, "no logs for session "+sessionID)
}
