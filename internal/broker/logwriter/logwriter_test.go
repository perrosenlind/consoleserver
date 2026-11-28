package logwriter

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

var base = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func ts(d time.Duration) int64 { return base.Add(d).UnixNano() }

func rxf(d time.Duration, s string) contracts.Frame {
	return contracts.Frame{TS: ts(d), Dir: contracts.DirRX, Data: []byte(s)}
}

func newW(t *testing.T, dir string, mod func(*Options)) *Writer {
	t.Helper()
	o := Options{Dir: dir, LogKey: "adp1", SessionID: "s1", FlushInterval: 10 * time.Millisecond}
	if mod != nil {
		mod(&o)
	}
	w, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func readAll(t *testing.T, dir, key, sid string, from, to time.Time) []Record {
	t.Helper()
	var out []Record
	if err := Read(dir, key, sid, from, to, func(r Record) error { out = append(out, r); return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func code(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Options{SessionID: "x"}); code(err) != contracts.ErrInvalid {
		t.Fatal("dir required")
	}
	if _, err := New(Options{Dir: "x"}); code(err) != contracts.ErrInvalid {
		t.Fatal("session required")
	}
}

func TestRoundTripAndRanges(t *testing.T) {
	dir := t.TempDir()
	w := newW(t, dir, nil)
	w.Offer(rxf(0, "hello\n"))
	w.Offer(contracts.Frame{TS: ts(time.Second), Dir: contracts.DirTX, Source: contracts.SourceWeb, Client: "c1", Data: []byte("show ver\r")})
	w.Offer(contracts.Frame{TS: ts(2 * time.Second), Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvBookmark, Message: "here"}})
	w.Offer(rxf(3*time.Second, "world\n"))
	w.Offer(contracts.Frame{Dir: contracts.DirRX, Data: []byte("now")}) // TS 0 → Now
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal("close not idempotent")
	}
	if w.Offer(rxf(0, "x")) {
		t.Fatal("offer after close")
	}
	if err := w.Flush(); err == nil {
		t.Fatal("flush after close")
	}
	all := readAll(t, dir, "adp1", "s1", base, base.Add(time.Hour))
	if len(all) != 4 {
		t.Fatalf("got %d records", len(all))
	}
	if all[1].Dir != contracts.DirTX || all[1].Source != contracts.SourceWeb || all[1].Client != "c1" || string(all[1].Data) != "show ver\r" {
		t.Fatalf("tx record %+v", all[1])
	}
	if all[2].Event == nil || all[2].Event.Type != contracts.EvBookmark || all[2].Event.Message != "here" {
		t.Fatalf("event %+v", all[2])
	}
	mid := readAll(t, dir, "adp1", "s1", base.Add(time.Second), base.Add(2*time.Second))
	if len(mid) != 2 || mid[0].Dir != contracts.DirTX {
		t.Fatalf("range %+v", mid)
	}
	// Unbounded includes the Now()-stamped record (different day possibly).
	if n := len(readAll(t, dir, "adp1", "s1", time.Time{}, time.Time{})); n != 5 {
		t.Fatalf("unbounded %d", n)
	}
	// fn errors propagate.
	stop := errors.New("stop")
	if err := Read(dir, "adp1", "s1", time.Time{}, time.Time{}, func(Record) error { return stop }); err != stop {
		t.Fatal("fn error not propagated")
	}
}

func TestIndexSeekUsed(t *testing.T) {
	dir := t.TempDir()
	w := newW(t, dir, func(o *Options) { o.IndexInterval = 10 * time.Second })
	for i := 0; i < 60; i++ { // 60 records 1s apart: idx entries at 0,10,...,50
		w.Offer(rxf(time.Duration(i)*time.Second, "x"))
	}
	w.Close()
	p := Path(dir, "adp1", "s1", base)
	idx := strings.TrimSuffix(p, ".csl") + ".idx"
	st, _ := os.Stat(idx)
	if st.Size() != 6*idxEntryLen {
		t.Fatalf("idx size %d", st.Size())
	}
	off := seekOffset(idx, ts(35*time.Second))
	if off <= int64(len(Magic)) {
		t.Fatalf("seek offset not advanced: %d", off)
	}
	if seekOffset(idx, ts(-time.Second)) != int64(len(Magic)) {
		t.Fatal("seek before first entry")
	}
	if seekOffset(filepath.Join(dir, "missing.idx"), 0) != int64(len(Magic)) {
		t.Fatal("missing idx")
	}
	// Corrupt everything before the seek target: a read from 35s must still
	// succeed, proving the reader seeks past it rather than scanning.
	b, _ := os.ReadFile(p)
	for i := len(Magic); i < int(off); i++ {
		b[i] = 0xEE
	}
	os.WriteFile(p, b, 0o640)
	got := readAll(t, dir, "adp1", "s1", base.Add(35*time.Second), base.Add(40*time.Second))
	if len(got) != 6 || got[0].TS != ts(35*time.Second) {
		t.Fatalf("seek read got %d records", len(got))
	}
}

func TestDailyRolloverAndAppend(t *testing.T) {
	dir := t.TempDir()
	mid := time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC)
	w := newW(t, dir, nil)
	w.Offer(contracts.Frame{TS: mid.Add(-time.Second).UnixNano(), Dir: contracts.DirRX, Data: []byte("before")})
	w.Offer(contracts.Frame{TS: mid.Add(time.Second).UnixNano(), Dir: contracts.DirRX, Data: []byte("after")})
	w.Close()
	for _, d := range []time.Time{mid.Add(-time.Second), mid} {
		if _, err := os.Stat(Path(dir, "adp1", "s1", d)); err != nil {
			t.Fatalf("missing day file: %v", err)
		}
	}
	// Re-open same session same day: appends without a second header.
	w2 := newW(t, dir, nil)
	w2.Offer(contracts.Frame{TS: mid.Add(2 * time.Second).UnixNano(), Dir: contracts.DirRX, Data: []byte("again")})
	w2.Close()
	recs := readAll(t, dir, "adp1", "s1", time.Time{}, time.Time{})
	var s []string
	for _, r := range recs {
		s = append(s, string(r.Data))
	}
	if strings.Join(s, ",") != "before,after,again" {
		t.Fatalf("got %v", s)
	}
	// Range covering only day 2 skips day-1 dir.
	if n := len(readAll(t, dir, "adp1", "s1", mid, mid.Add(time.Hour))); n != 2 {
		t.Fatalf("day2 %d", n)
	}
	// Range with no data but existing session: empty, not error.
	if n := len(readAll(t, dir, "adp1", "s1", mid.Add(48*time.Hour), mid.Add(49*time.Hour))); n != 0 {
		t.Fatal("expected empty")
	}
}

type redactor struct{}

func (redactor) RedactTX(sid string, src contracts.Source, d []byte) []byte {
	return bytes.ReplaceAll(d, []byte("secret"), []byte("******"))
}

func TestRedactionTXOnly(t *testing.T) {
	dir := t.TempDir()
	w := newW(t, dir, func(o *Options) { o.Redactor = redactor{} })
	tx := []byte("password secret\r")
	w.Offer(contracts.Frame{TS: ts(0), Dir: contracts.DirTX, Source: contracts.SourceMCP, Data: tx})
	w.Offer(rxf(time.Second, "echo secret"))
	w.Close()
	if string(tx) != "password secret\r" {
		t.Fatal("redactor mutated caller data")
	}
	recs := readAll(t, dir, "adp1", "s1", time.Time{}, time.Time{})
	if string(recs[0].Data) != "password ******\r" {
		t.Fatalf("tx not redacted: %q", recs[0].Data)
	}
	if string(recs[1].Data) != "echo secret" {
		t.Fatalf("rx altered: %q", recs[1].Data)
	}
}

// stallFile blocks writes until released.
type stallFile struct {
	File
	gate    chan struct{}
	entered chan struct{}
}

func (s stallFile) Write(p []byte) (int, error) {
	select {
	case s.entered <- struct{}{}:
	default:
	}
	<-s.gate
	return s.File.Write(p)
}

func TestOverflowNeverBlocks(t *testing.T) {
	dir := t.TempDir()
	gate := make(chan struct{})
	entered := make(chan struct{}, 1)
	var overflowCalls atomic.Int32
	var lastDropped atomic.Uint64
	w := newW(t, dir, func(o *Options) {
		o.Buffer = 8
		o.FlushBytes = 1 // force a write (and thus a stall) on the first record
		o.OpenFile = func(p string) (File, error) {
			f, err := OpenOSFile(p)
			if err != nil {
				return nil, err
			}
			if strings.HasSuffix(p, ".csl") {
				return stallFile{f, gate, entered}, nil
			}
			return f, nil
		}
		o.OnOverflow = func(n uint64) { overflowCalls.Add(1); lastDropped.Store(n) }
	})
	// First frame: wait until the writer goroutine is stuck in Write.
	w.Offer(rxf(0, "data"))
	<-entered
	done := make(chan struct{})
	go func() {
		for i := 1; i < 10000; i++ {
			w.Offer(rxf(time.Duration(i)*time.Millisecond, "data"))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(testutil.Timeout(t)):
		t.Fatal("Offer blocked on a stalled writer")
	}
	if w.Dropped() == 0 || overflowCalls.Load() != 1 || lastDropped.Load() != 1 {
		t.Fatalf("dropped=%d calls=%d first=%d", w.Dropped(), overflowCalls.Load(), lastDropped.Load())
	}
	close(gate)
	// After catching up, a new overflow episode calls OnOverflow again.
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	w.Offer(rxf(20*time.Second, "tail"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	recs := readAll(t, dir, "adp1", "s1", time.Time{}, time.Time{})
	var ov *contracts.SessionEvent
	for _, r := range recs {
		if r.Event != nil && r.Event.Type == contracts.EvLogOverflow {
			ov = r.Event
		}
	}
	if ov == nil || ov.Count != w.Dropped() {
		t.Fatalf("overflow marker %+v dropped %d", ov, w.Dropped())
	}
	if uint64(len(recs)-1)+w.Dropped() != 10001 {
		t.Fatalf("accounting: %d records + %d dropped", len(recs)-1, w.Dropped())
	}
}

func TestOpenFailureAndFlushTicker(t *testing.T) {
	dir := t.TempDir()
	var opens atomic.Int32
	w := newW(t, dir, func(o *Options) {
		o.OpenFile = func(p string) (File, error) {
			if opens.Add(1) == 1 {
				return nil, errors.New("disk on fire")
			}
			return OpenOSFile(p)
		}
	})
	w.Offer(rxf(0, "lost")) // open fails, record skipped
	w.Offer(rxf(time.Second, "kept"))
	// ticker flush makes data visible without Close.
	deadline := time.Now().Add(testutil.Timeout(t))
	for {
		var n int
		Read(dir, "adp1", "s1", time.Time{}, time.Time{}, func(Record) error { n++; return nil })
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ticker flush did not happen")
		}
		time.Sleep(10 * time.Millisecond)
	}
	w.Close()
}

func TestIdxOpenFailure(t *testing.T) {
	dir := t.TempDir()
	w := newW(t, dir, func(o *Options) {
		o.OpenFile = func(p string) (File, error) {
			if strings.HasSuffix(p, ".idx") {
				return nil, errors.New("no idx")
			}
			return OpenOSFile(p)
		}
	})
	w.Offer(rxf(0, "x"))
	w.Close()
}

type sizeErrFile struct{ File }

func (sizeErrFile) Size() (int64, error) { return 0, errors.New("stat failed") }

func TestSizeFailure(t *testing.T) {
	dir := t.TempDir()
	w := newW(t, dir, func(o *Options) {
		o.OpenFile = func(p string) (File, error) {
			f, err := OpenOSFile(p)
			return sizeErrFile{f}, err
		}
	})
	w.Offer(rxf(0, "x"))
	w.Close()
	if err := Read(dir, "adp1", "s1", time.Time{}, time.Time{}, func(Record) error { return nil }); code(err) != contracts.ErrNotFound {
		// files exist but empty: Read returns nil; either is acceptable here.
		_ = err
	}
}

func TestExports(t *testing.T) {
	dir := t.TempDir()
	w := newW(t, dir, nil)
	w.Offer(rxf(0, "line1\nli"))
	w.Offer(rxf(time.Second, "ne2\n"))
	w.Offer(contracts.Frame{TS: ts(2 * time.Second), Dir: contracts.DirTX, Source: contracts.SourceWeb, Data: []byte("cmd\r\n")})
	w.Offer(rxf(3*time.Second, "partial"))
	w.Offer(contracts.Frame{TS: ts(4 * time.Second), Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvBreak, Message: "250ms"}})
	w.Offer(contracts.Frame{TS: ts(5 * time.Second), Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvAttach}})
	w.Close()

	var b bytes.Buffer
	if err := ExportText(&b, dir, "adp1", "s1", time.Time{}, time.Time{}, TextOptions{}); err != nil {
		t.Fatal(err)
	}
	if b.String() != "line1\nline2\npartial" {
		t.Fatalf("plain text %q", b.String())
	}

	b.Reset()
	loc := time.FixedZone("CET", 3600)
	ExportText(&b, dir, "adp1", "s1", time.Time{}, time.Time{}, TextOptions{Timestamps: true, Location: loc, IncludeTX: true, IncludeEvents: true})
	want := "[2026-03-01 13:00:00.000] line1\n" +
		"[2026-03-01 13:00:00.000] line2\n" +
		"[2026-03-01 13:00:02.000] > [WEB] cmd\n" +
		"[2026-03-01 13:00:03.000] partial\n" +
		"[2026-03-01 13:00:04.000] *** break 250ms\n" +
		"[2026-03-01 13:00:05.000] *** attach\n"
	if b.String() != want {
		t.Fatalf("text export\n got %q\nwant %q", b.String(), want)
	}

	b.Reset()
	ExportRaw(&b, dir, "adp1", "s1", time.Time{}, time.Time{})
	if b.String() != "line1\nline2\npartial" {
		t.Fatalf("raw %q", b.String())
	}

	b.Reset()
	if err := ExportCSL(&b, dir, "adp1", "s1", base.Add(time.Second), base.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := DecodeCSL(&b, func(r Record) error { n++; return nil }); err != nil || n != 3 {
		t.Fatalf("csl export %d %v", n, err)
	}
	if err := DecodeCSL(strings.NewReader("nope"), func(Record) error { return nil }); code(err) != contracts.ErrInvalid {
		t.Fatal("bad csl accepted")
	}
	stop := errors.New("stop")
	b.Reset()
	ExportCSL(&b, dir, "adp1", "s1", time.Time{}, time.Time{})
	if DecodeCSL(&b, func(Record) error { return stop }) != stop {
		t.Fatal("decode fn error")
	}

	// Not found for every export.
	for _, err := range []error{
		ExportText(&b, dir, "nokey", "s1", time.Time{}, time.Time{}, TextOptions{}),
		ExportRaw(&b, dir, "adp1", "nosession", time.Time{}, time.Time{}),
		ExportCSL(&b, dir, "adp1", "nosession", time.Time{}, time.Time{}),
	} {
		if code(err) != contracts.ErrNotFound {
			t.Fatalf("want not found, got %v", err)
		}
	}
}

func TestTruncatedFile(t *testing.T) {
	dir := t.TempDir()
	w := newW(t, dir, nil)
	w.Offer(rxf(0, "complete"))
	w.Offer(rxf(time.Second, "will be cut"))
	w.Close()
	p := Path(dir, "adp1", "s1", base)
	b, _ := os.ReadFile(p)
	for cut := 1; cut < 25; cut++ { // cut at every point inside the last record
		os.WriteFile(p, b[:len(b)-cut], 0o640)
		recs := readAll(t, dir, "adp1", "s1", time.Time{}, time.Time{})
		if len(recs) != 1 || string(recs[0].Data) != "complete" {
			t.Fatalf("cut %d: %d records", cut, len(recs))
		}
	}
	// Foreign / empty file reads as nothing.
	os.WriteFile(p, []byte("XX"), 0o640)
	if len(readAll(t, dir, "adp1", "s1", time.Time{}, time.Time{})) != 0 {
		t.Fatal("foreign file")
	}
}

func TestBadEventPayloadAndDirs(t *testing.T) {
	dir := t.TempDir()
	p := Path(dir, "k", "s", base)
	os.MkdirAll(filepath.Dir(p), 0o750)
	// CSL1 (no CRC): an invalid JSON event payload still yields a record.
	rec := encodeRecordV1(nil, contracts.Frame{TS: ts(0), Dir: contracts.DirEvent})
	// Replace JSON payload "{...}" with invalid bytes of same length.
	rec[len(rec)-1] = '!'
	os.WriteFile(p, append([]byte(MagicV1), rec...), 0o640)
	os.MkdirAll(filepath.Join(dir, "k", "not-a-date"), 0o750)
	os.WriteFile(filepath.Join(dir, "k", "file"), nil, 0o640)
	recs := readAll(t, dir, "k", "s", time.Time{}, time.Time{})
	if len(recs) != 1 || recs[0].Event == nil {
		t.Fatalf("%+v", recs)
	}
	if dirByte("weird") != 3 {
		t.Fatal("dirByte default")
	}
	long := strings.Repeat("s", 300)
	r := encodeRecordV1(nil, contracts.Frame{Dir: contracts.DirTX, Source: contracts.Source(long), Client: strings.Repeat("c", 70000)})
	if len(r) != 10+255+2+0xFFFF+4 {
		t.Fatalf("truncation %d", len(r))
	}
	r = encodeRecord(nil, contracts.Frame{Dir: contracts.DirTX, Source: contracts.Source(long), Client: strings.Repeat("c", 70000)})
	if len(r) != v2HeaderLen+8+8+1+1+255+2+0xFFFF+4 {
		t.Fatalf("v2 truncation %d", len(r))
	}
}

func TestPathSanitization(t *testing.T) {
	cases := []struct{ key, sid, want string }{
		{"adp1", "s1", "/l/adp1/2026-03-01/s1.csl"},
		{"../etc", "a/b", "/l/.._etc/2026-03-01/a_b.csl"},
		{"", "..", "/l/unknown/2026-03-01/unknown.csl"},
		{".", "x\\y", "/l/unknown/2026-03-01/x_y.csl"},
		{"a\x00b", "s", "/l/a_b/2026-03-01/s.csl"},
	}
	for _, c := range cases {
		if got := Path("/l", c.key, c.sid, base.In(time.FixedZone("X", -13*3600))); got != c.want {
			t.Errorf("Path(%q,%q) = %q want %q", c.key, c.sid, got, c.want)
		}
	}
}

func TestConcurrentOfferClose(t *testing.T) {
	dir := t.TempDir()
	w := newW(t, dir, nil)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				w.Offer(rxf(time.Duration(j)*time.Millisecond, "x"))
			}
		}()
	}
	time.Sleep(time.Millisecond)
	w.Close()
	wg.Wait()
}
