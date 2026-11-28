package cslseek

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/replay/cslseek/csltest"
	"github.com/perrosenlind/consoleserver/internal/broker/logwriter"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const (
	owner = "01JADAPTER0000000000000001"
	sid   = "01JSESSION0000000000000001"
)

// writeSpan writes one RX record per second for n seconds starting at Base.
func writeSpan(t *testing.T, dir string, n int) {
	t.Helper()
	var frames []contracts.Frame
	for i := 0; i < n; i++ {
		frames = append(frames, csltest.RX(time.Duration(i)*time.Second, fmt.Sprintf("line %d\r\n", i)))
	}
	csltest.Write(t, dir, owner, sid, 10*time.Second, frames...)
}

func TestRangeOf(t *testing.T) {
	if r := RangeOf(time.Time{}, time.Time{}); r != (Range{}) {
		t.Fatalf("open range = %+v", r)
	}
	r := RangeOf(csltest.Base, csltest.Base.Add(time.Second))
	if r.From != csltest.Base.UnixNano() || r.To != csltest.Base.Add(time.Second).UnixNano() {
		t.Fatalf("range = %+v", r)
	}
}

func TestSegmentsAndScan(t *testing.T) {
	dir := t.TempDir()
	writeSpan(t, dir, 100)
	segs, err := Segments(dir, owner, sid, Range{})
	if err != nil || len(segs) != 1 {
		t.Fatalf("Segments = %v, %v", segs, err)
	}
	if segs[0].Size == 0 || !segs[0].Day.Equal(time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("segment = %+v", segs[0])
	}
	ctx := context.Background()
	var got []int64
	r := Range{From: csltest.Base.Add(42 * time.Second).UnixNano(), To: csltest.Base.Add(45 * time.Second).UnixNano()}
	if err := Scan(ctx, segs[0], r, func(rec logwriter.Record) error {
		got = append(got, (rec.TS-csltest.Base.UnixNano())/int64(time.Second))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "[42 43 44 45]" {
		t.Fatalf("scan = %v", got)
	}
	// ErrStop is returned unchanged.
	n := 0
	err = Scan(ctx, segs[0], Range{}, func(logwriter.Record) error {
		n++
		if n == 3 {
			return ErrStop
		}
		return nil
	})
	if !errors.Is(err, ErrStop) || n != 3 {
		t.Fatalf("stop: n=%d err=%v", n, err)
	}
	// Cancelled context.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := Scan(cctx, segs[0], Range{}, func(logwriter.Record) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel err = %v", err)
	}
}

func TestScanCancelMidway(t *testing.T) {
	dir := t.TempDir()
	writeSpan(t, dir, 1000)
	segs, _ := Segments(dir, owner, sid, Range{})
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	err := Scan(ctx, segs[0], Range{}, func(logwriter.Record) error {
		n++
		if n == 10 {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) || n >= 1000 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestSegmentsMultiDay(t *testing.T) {
	dir := t.TempDir()
	day2 := 24 * time.Hour
	csltest.Write(t, dir, owner, sid, 0,
		csltest.RX(0, "a\n"), csltest.RX(day2, "b\n"), csltest.RX(2*day2, "c\n"))
	all, err := Segments(dir, owner, sid, Range{})
	if err != nil || len(all) != 3 {
		t.Fatalf("all = %v %v", all, err)
	}
	mid, err := Segments(dir, owner, sid, RangeOf(csltest.Base.Add(day2-time.Hour), csltest.Base.Add(day2+time.Hour)))
	if err != nil || len(mid) != 1 || mid[0].Day.Day() != 29 {
		t.Fatalf("mid = %v %v", mid, err)
	}
	none, err := Segments(dir, owner, sid, RangeOf(csltest.Base.Add(10*day2), time.Time{}))
	if err != nil || len(none) != 0 {
		t.Fatalf("none = %v %v", none, err)
	}
	if _, err := Segments(dir, owner, "nope", Range{}); !isCode(err, contracts.ErrNotFound) {
		t.Fatalf("missing session err = %v", err)
	}
	if _, err := Segments(dir, "nope", sid, Range{}); !isCode(err, contracts.ErrNotFound) {
		t.Fatalf("missing owner err = %v", err)
	}
	// Junk entries are ignored.
	os.WriteFile(filepath.Join(dir, owner, "README"), []byte("x"), 0o644)
	os.MkdirAll(filepath.Join(dir, owner, "not-a-day"), 0o755)
	if segs, err := Segments(dir, owner, sid, Range{}); err != nil || len(segs) != 3 {
		t.Fatalf("with junk = %v %v", segs, err)
	}
}

func isCode(err error, code contracts.ErrorCode) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) && ce.Code == code
}

func TestIdxSeek(t *testing.T) {
	dir := t.TempDir()
	writeSpan(t, dir, 100)
	segs, _ := Segments(dir, owner, sid, Range{})
	idx := segs[0].IdxPath()
	b, err := os.ReadFile(idx)
	if err != nil || len(b) < 2*idxEntryLen {
		t.Fatalf("idx: %d bytes, %v", len(b), err)
	}
	// Brute-force reference.
	ref := func(target int64) int64 {
		off := int64(len(logwriter.Magic))
		for i := 0; i+idxEntryLen <= len(b); i += idxEntryLen {
			if int64(binary.BigEndian.Uint64(b[i:])) > target {
				break
			}
			off = int64(binary.BigEndian.Uint64(b[i+8:]))
		}
		return off
	}
	for s := -5; s < 110; s++ {
		target := csltest.Base.Add(time.Duration(s) * time.Second).UnixNano()
		if got, want := IdxSeek(idx, target), ref(target); got != want {
			t.Fatalf("IdxSeek(%ds) = %d, want %d", s, got, want)
		}
	}
	if got := IdxSeek(filepath.Join(dir, "missing.idx"), 0); got != int64(len(logwriter.Magic)) {
		t.Fatalf("missing idx = %d", got)
	}
	// A partial trailing entry is ignored.
	os.WriteFile(idx, append(append([]byte{}, b...), 1, 2, 3), 0o644)
	last := csltest.Base.Add(200 * time.Second).UnixNano()
	if got := IdxSeek(idx, last); got != ref(last) {
		t.Fatalf("partial tail: %d want %d", got, ref(last))
	}
	// A corrupt offset (below the header) falls back to the header.
	bad := make([]byte, idxEntryLen)
	binary.BigEndian.PutUint64(bad, 1)
	os.WriteFile(idx, bad, 0o644)
	if got := IdxSeek(idx, 5); got != int64(len(logwriter.Magic)) {
		t.Fatalf("corrupt = %d", got)
	}
	if got := lastIdxOffset(idx); got != int64(len(logwriter.Magic)) {
		t.Fatalf("corrupt last = %d", got)
	}
	if got := lastIdxOffset(filepath.Join(dir, "missing.idx")); got != int64(len(logwriter.Magic)) {
		t.Fatalf("missing last = %d", got)
	}
}

func TestScanWithoutIndexAndBadOffsets(t *testing.T) {
	dir := t.TempDir()
	writeSpan(t, dir, 30)
	segs, _ := Segments(dir, owner, sid, Range{})
	os.Remove(segs[0].IdxPath())
	n := 0
	r := Range{From: csltest.Base.Add(20 * time.Second).UnixNano()}
	if err := Scan(context.Background(), segs[0], r, func(logwriter.Record) error { n++; return nil }); err != nil || n != 10 {
		t.Fatalf("no idx: n=%d err=%v", n, err)
	}
	// Index pointing past EOF falls back to the start.
	e := make([]byte, idxEntryLen)
	binary.BigEndian.PutUint64(e[8:], 1<<40)
	os.WriteFile(segs[0].IdxPath(), e, 0o644)
	n = 0
	if err := Scan(context.Background(), segs[0], r, func(logwriter.Record) error { n++; return nil }); err != nil || n != 10 {
		t.Fatalf("bad idx: n=%d err=%v", n, err)
	}
}

func TestFirstLastTS(t *testing.T) {
	dir := t.TempDir()
	writeSpan(t, dir, 100)
	segs, _ := Segments(dir, owner, sid, Range{})
	ctx := context.Background()
	first, ok := FirstTS(ctx, segs[0])
	if !ok || first != csltest.Base.UnixNano() {
		t.Fatalf("first = %d %v", first, ok)
	}
	last, ok := LastTS(ctx, segs[0])
	if !ok || last != csltest.Base.Add(99*time.Second).UnixNano() {
		t.Fatalf("last = %d %v", last, ok)
	}
	// Empty / foreign / truncated files.
	empty := Segment{Path: filepath.Join(dir, "empty.csl")}
	os.WriteFile(empty.Path, nil, 0o644)
	if _, ok := FirstTS(ctx, empty); ok {
		t.Fatal("empty first")
	}
	if _, ok := LastTS(ctx, empty); ok {
		t.Fatal("empty last")
	}
	if err := Scan(ctx, Segment{Path: filepath.Join(dir, "missing.csl")}, Range{}, func(logwriter.Record) error { return nil }); err == nil {
		t.Fatal("missing file scanned")
	}
	b, _ := os.ReadFile(segs[0].Path)
	trunc := Segment{Path: filepath.Join(dir, "trunc.csl")}
	os.WriteFile(trunc.Path, b[:len(b)-3], 0o644)
	n := 0
	Scan(ctx, trunc, Range{}, func(logwriter.Record) error { n++; return nil })
	if n != 99 {
		t.Fatalf("truncated tail decoded %d records", n)
	}
}

func TestSessionsAndFindLogKey(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	if s, tr, err := Sessions(ctx, filepath.Join(dir, "missing"), Range{}, 0); err != nil || tr || len(s) != 0 {
		t.Fatalf("missing dir: %v %v %v", s, tr, err)
	}
	csltest.Write(t, dir, "ownerB", "s2", 0, csltest.RX(0, "x"), csltest.RX(24*time.Hour, "y"))
	csltest.Write(t, dir, "ownerA", "s1", 0, csltest.RX(48*time.Hour, "z"))
	csltest.Write(t, dir, "ownerA", "s0", 0, csltest.RX(48*time.Hour, "z"))
	os.MkdirAll(filepath.Join(dir, ".shadow", "2026-11-28"), 0o755)
	os.WriteFile(filepath.Join(dir, "stray"), nil, 0o644)
	os.MkdirAll(filepath.Join(dir, "ownerA", "2026-11-30", "sub.csl"), 0o755)
	os.WriteFile(filepath.Join(dir, "ownerA", "2026-11-30", "note.txt"), nil, 0o644)
	all, tr, err := Sessions(ctx, dir, Range{}, 0)
	if err != nil || tr || len(all) != 3 {
		t.Fatalf("all = %+v %v %v", all, tr, err)
	}
	if all[0].SessionID != "s2" || all[0].Segments != 2 || all[0].LastDay.Day() != 29 || all[0].Bytes == 0 {
		t.Fatalf("first = %+v", all[0])
	}
	if all[1].SessionID != "s0" || all[2].SessionID != "s1" {
		t.Fatalf("order = %+v", all)
	}
	lim, tr, err := Sessions(ctx, dir, Range{}, 1)
	if err != nil || !tr || len(lim) != 1 {
		t.Fatalf("limited = %+v %v %v", lim, tr, err)
	}
	rng, _, _ := Sessions(ctx, dir, RangeOf(csltest.Base.Add(47*time.Hour), time.Time{}), 0)
	if len(rng) != 2 {
		t.Fatalf("ranged = %+v", rng)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := Sessions(cctx, dir, Range{}, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel = %v", err)
	}
	if k, err := FindLogKey(dir, "s1", 0); err != nil || k != "ownerA" {
		t.Fatalf("FindLogKey = %q %v", k, err)
	}
	if _, err := FindLogKey(dir, "s9", 0); !isCode(err, contracts.ErrNotFound) {
		t.Fatalf("FindLogKey missing = %v", err)
	}
	if _, err := FindLogKey(dir, "s2", 1); !isCode(err, contracts.ErrNotFound) {
		t.Fatalf("FindLogKey bounded = %v", err) // ownerA is checked first and lacks s2
	}
	if _, err := FindLogKey(filepath.Join(dir, "missing"), "s1", 0); !isCode(err, contracts.ErrNotFound) {
		t.Fatalf("FindLogKey no dir = %v", err)
	}
}
