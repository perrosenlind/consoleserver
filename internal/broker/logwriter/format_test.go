package logwriter

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func decodeAll(t *testing.T, b []byte) []Record {
	t.Helper()
	var out []Record
	if err := DecodeCSL(bytes.NewReader(b), func(r Record) error { out = append(out, r); return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func texts(rs []Record) string {
	var s []string
	for _, r := range rs {
		switch {
		case r.Dir == contracts.DirEvent && r.Event != nil && r.Event.Type == contracts.EvGap:
			s = append(s, "<gap:"+r.Event.Data["reason"].(string)+">")
		default:
			s = append(s, string(r.Data))
		}
	}
	return strings.Join(s, ",")
}

func v2stream(frames ...contracts.Frame) ([]byte, []int) {
	b := []byte(MagicV2)
	var starts []int
	for _, f := range frames {
		starts = append(starts, len(b))
		b = encodeRecord(b, f)
	}
	return b, starts
}

// CSL2 readers resynchronise after a corrupt record or inserted garbage and
// report the skipped bytes as an explicit gap; later records are not lost.
func TestCSL2Resync(t *testing.T) {
	b, starts := v2stream(rxf(0, "one"), rxf(time.Second, "two"), contracts.Frame{TS: ts(2 * time.Second), Seq: 42, Dir: contracts.DirTX, Source: contracts.SourceMCP, Client: "c", Data: []byte("three")})
	if got := texts(decodeAll(t, b)); got != "one,two,three" {
		t.Fatal(got)
	}
	if rs := decodeAll(t, b); rs[2].Seq != 42 || rs[2].Source != contracts.SourceMCP || rs[2].Client != "c" {
		t.Fatalf("%+v", rs[2])
	}
	// Flip a payload byte of record 2: CRC mismatch.
	bad := append([]byte(nil), b...)
	bad[starts[2]-1] ^= 0xFF
	if got := texts(decodeAll(t, bad)); got != "one,<gap:log_corrupt>,three" {
		t.Fatal(got)
	}
	// Garbage (including a fake sync word) between records 1 and 2.
	junk := binary.BigEndian.AppendUint32([]byte("garbage"), syncWord)
	junk = append(junk, 0xFF, 0xFF, 0xFF, 0xFF, 1, 2) // absurd length
	ins := append(append(append([]byte(nil), b[:starts[1]]...), junk...), b[starts[1]:]...)
	if got := texts(decodeAll(t, ins)); got != "one,<gap:log_corrupt>,two,three" {
		t.Fatal(got)
	}
	// A plausible length that runs past EOF, followed by a real record.
	fake := binary.BigEndian.AppendUint32(nil, syncWord)
	fake = binary.BigEndian.AppendUint32(fake, 1<<20)
	fake = append(fake, 0, 0, 0, 0)
	ins = append(append(append([]byte(nil), b[:starts[2]]...), fake...), b[starts[2]:]...)
	if got := texts(decodeAll(t, ins)); got != "one,two,<gap:log_corrupt>,three" {
		t.Fatal(got)
	}
	// Torn tail: every cut ends cleanly, without a gap.
	for cut := starts[2] + 1; cut < len(b); cut++ {
		if got := texts(decodeAll(t, b[:cut])); got != "one,two" {
			t.Fatalf("cut %d: %s", cut, got)
		}
	}
	if err := DecodeCSL(strings.NewReader("CSL9"), func(Record) error { return nil }); err == nil {
		t.Fatal("unknown magic")
	}
}

// Records larger than the decoder's read window are reassembled.
func TestCSL2LargeRecord(t *testing.T) {
	big := strings.Repeat("x", 300<<10)
	b, _ := v2stream(rxf(0, big), rxf(time.Second, "after"))
	rs := decodeAll(t, b)
	if len(rs) != 2 || string(rs[0].Data) != big || string(rs[1].Data) != "after" {
		t.Fatal(len(rs))
	}
	if ValidMagic([]byte("CS")) || !ValidMagic([]byte(MagicV1)) {
		t.Fatal("ValidMagic")
	}
	// Bodies are bounded: an oversized payload is cut at maxBodyV2.
	huge := encodeRecord(nil, contracts.Frame{Dir: contracts.DirRX, Data: make([]byte, maxBodyV2+10)})
	if len(huge) != v2HeaderLen+maxBodyV2 {
		t.Fatal(len(huge))
	}
	if _, ok := parseBodyV2(make([]byte, 3)); ok {
		t.Fatal("short body")
	}
}

// Regression (§88 #2): a torn write followed by a restart on the same UTC
// day must not leave new records behind garbage. The writer truncates the
// torn record and drops index entries past the new end.
func TestReopenTruncatesTornTail(t *testing.T) {
	dir := t.TempDir()
	w := newW(t, dir, nil)
	w.Offer(rxf(0, "before-1"))
	w.Offer(rxf(time.Second, "before-2"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	p := Path(dir, "adp1", "s1", base)
	good, _ := os.Stat(p)
	// Power loss mid-write: half a record, plus an index entry for it.
	torn := encodeRecord(nil, rxf(2*time.Second, "torn-record-payload"))
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.Write(torn[:len(torn)/2])
	f.Close()
	idx := strings.TrimSuffix(p, ".csl") + ".idx"
	var e [idxEntryLen + 5]byte
	binary.BigEndian.PutUint64(e[0:], uint64(ts(2*time.Second)))
	binary.BigEndian.PutUint64(e[8:], uint64(good.Size()))
	fi, _ := os.OpenFile(idx, os.O_APPEND|os.O_WRONLY, 0)
	fi.Write(e[:]) // full stale entry + partial entry
	fi.Close()

	w2 := newW(t, dir, nil)
	w2.Offer(rxf(3*time.Second, "after"))
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	rs := readAll(t, dir, "adp1", "s1", time.Time{}, time.Time{})
	if got := texts(rs); got != "before-1,before-2,after" {
		t.Fatalf("records after torn tail + append: %s", got)
	}
	// Seeking via the repaired index still works.
	if got := texts(readAll(t, dir, "adp1", "s1", base.Add(3*time.Second), time.Time{})); got != "after" {
		t.Fatal(got)
	}
	ib, _ := os.ReadFile(idx)
	if len(ib)%idxEntryLen != 0 {
		t.Fatal("partial index entry kept")
	}
	for i := 0; i < len(ib); i += idxEntryLen {
		if off := int64(binary.BigEndian.Uint64(ib[i+8:])); off == good.Size() && binary.BigEndian.Uint64(ib[i:]) == uint64(ts(2*time.Second)) {
			t.Fatal("stale index entry kept")
		}
	}
}

// Legacy CSL1 files stay readable and, reopened on the same day, are
// appended to in CSL1 after their torn tail is cut.
func TestCSL1Compatibility(t *testing.T) {
	dir := t.TempDir()
	p := Path(dir, "adp1", "s1", base)
	os.MkdirAll(filepath.Dir(p), 0o750)
	b := []byte(MagicV1)
	b = encodeRecordV1(b, rxf(0, "legacy-1"))
	b = encodeRecordV1(b, contracts.Frame{TS: ts(time.Second), Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvBookmark}})
	full := encodeRecordV1(nil, rxf(2*time.Second, "torn"))
	b = append(b, full[:5]...)
	os.WriteFile(p, b, 0o640)
	w := newW(t, dir, nil)
	w.Offer(rxf(3*time.Second, "appended"))
	w.Close()
	raw, _ := os.ReadFile(p)
	if string(raw[:4]) != MagicV1 {
		t.Fatal("legacy file header changed")
	}
	rs := readAll(t, dir, "adp1", "s1", time.Time{}, time.Time{})
	if len(rs) != 3 || string(rs[0].Data) != "legacy-1" || rs[1].Event == nil || string(rs[2].Data) != "appended" {
		t.Fatalf("%+v", rs)
	}
	// Export re-encodes as CSL2.
	var out bytes.Buffer
	if err := ExportCSL(&out, dir, "adp1", "s1", time.Time{}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(out.Bytes(), []byte(MagicV2)) || len(decodeAll(t, out.Bytes())) != 3 {
		t.Fatal("export")
	}
	if v, err := RepairTail(p); v != MagicV1 || err != nil {
		t.Fatal(v, err)
	}
}

// A file with a torn or foreign header is moved aside; a fresh CSL2 file
// starts.
func TestRepairCorruptHeader(t *testing.T) {
	dir := t.TempDir()
	p := Path(dir, "adp1", "s1", base)
	os.MkdirAll(filepath.Dir(p), 0o750)
	os.WriteFile(p, []byte("CS"), 0o640)
	w := newW(t, dir, nil)
	w.Offer(rxf(0, "fresh"))
	w.Close()
	if got := texts(readAll(t, dir, "adp1", "s1", time.Time{}, time.Time{})); got != "fresh" {
		t.Fatal(got)
	}
	m, _ := filepath.Glob(p + ".corrupt-*")
	if len(m) != 1 {
		t.Fatal("not moved aside", m)
	}
	if v, err := RepairTail(filepath.Join(dir, "missing.csl")); v != "" || err != nil {
		t.Fatal(v, err)
	}
	empty := filepath.Join(dir, "empty.csl")
	os.WriteFile(empty, nil, 0o640)
	if v, err := RepairTail(empty); v != "" || err != nil {
		t.Fatal(v, err)
	}
	// Stale index pointing at garbage: the scan falls back to the header.
	b, _ := v2stream(rxf(0, "a"), rxf(time.Second, "b"))
	gp := filepath.Join(dir, "g.csl")
	os.WriteFile(gp, append(b, []byte("trailing-garbage")...), 0o640)
	var e [idxEntryLen]byte
	binary.BigEndian.PutUint64(e[8:], uint64(len(b)+3))
	os.WriteFile(filepath.Join(dir, "g.idx"), e[:], 0o640)
	if v, err := RepairTail(gp); v != MagicV2 || err != nil {
		t.Fatal(v, err)
	}
	if st, _ := os.Stat(gp); st.Size() != int64(len(b)) {
		t.Fatal("not truncated to the last good record", st.Size(), len(b))
	}
}

type syncFile struct {
	File
	syncs *atomic.Int32
}

func (s syncFile) Sync() error { s.syncs.Add(1); return nil }

func TestSyncPolicy(t *testing.T) {
	for _, c := range []struct {
		interval time.Duration
		during   bool
	}{{-1, false}, {time.Millisecond, true}} {
		dir := t.TempDir()
		var n atomic.Int32
		w := newW(t, dir, func(o *Options) {
			o.SyncInterval = c.interval
			o.OpenFile = func(p string) (File, error) {
				f, err := OpenOSFile(p)
				if err != nil || !strings.HasSuffix(p, ".csl") {
					return f, err
				}
				return syncFile{File: f, syncs: &n}, nil
			}
		})
		w.Offer(rxf(0, "x"))
		time.Sleep(30 * time.Millisecond) // a few flush ticks
		w.Offer(rxf(time.Second, "y"))
		if c.during {
			for i := 0; i < 500 && n.Load() == 0; i++ {
				time.Sleep(5 * time.Millisecond)
			}
			if n.Load() == 0 {
				t.Fatal("no periodic sync")
			}
		} else if n.Load() != 0 {
			t.Fatal("synced before close with a negative interval")
		}
		before := n.Load()
		w.Close()
		if c.during {
			continue // the ticker may already have synced the last write
		}
		if n.Load() != before+1 {
			t.Fatalf("interval %v: close must sync once more (%d -> %d)", c.interval, before, n.Load())
		}
	}
}

// Seq from the frame is persisted (CSL2).
func TestSeqPersisted(t *testing.T) {
	dir := t.TempDir()
	w := newW(t, dir, nil)
	w.Offer(contracts.Frame{TS: ts(0), Seq: 7, Dir: contracts.DirRX, Data: []byte("a")})
	w.Close()
	if rs := readAll(t, dir, "adp1", "s1", time.Time{}, time.Time{}); len(rs) != 1 || rs[0].Seq != 7 {
		t.Fatalf("%+v", rs)
	}
}
