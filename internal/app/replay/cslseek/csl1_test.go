package cslseek

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/replay/cslseek/csltest"
	"github.com/perrosenlind/consoleserver/internal/broker/logwriter"
)

// csl1Record hand-encodes a legacy CSL1 RX record.
func csl1Record(ts int64, data string) []byte {
	b := binary.BigEndian.AppendUint64(nil, uint64(ts))
	b = append(b, 1, 0)                     // dir rx, no source
	b = binary.BigEndian.AppendUint16(b, 0) // no client
	b = binary.BigEndian.AppendUint32(b, uint32(len(data)))
	return append(b, data...)
}

// Segments written by older brokers (CSL1) stay readable after the CSL2
// format bump, including a mid-file seek through the index.
func TestScanLegacyCSL1(t *testing.T) {
	dir := t.TempDir()
	p := logwriter.Path(dir, owner, sid, csltest.Base)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	b := []byte(logwriter.MagicV1)
	b = append(b, csl1Record(csltest.Base.UnixNano(), "old-1")...)
	off2 := len(b)
	b = append(b, csl1Record(csltest.Base.Add(time.Minute).UnixNano(), "old-2")...)
	if err := os.WriteFile(p, b, 0o640); err != nil {
		t.Fatal(err)
	}
	var idx []byte
	idx = binary.BigEndian.AppendUint64(idx, uint64(csltest.Base.Add(time.Minute).UnixNano()))
	idx = binary.BigEndian.AppendUint64(idx, uint64(off2))
	_ = os.WriteFile(filepath.Join(filepath.Dir(p), sid+".idx"), idx, 0o640)

	segs, err := Segments(dir, owner, sid, Range{})
	if err != nil || len(segs) != 1 {
		t.Fatal(segs, err)
	}
	var got []string
	if err := Scan(context.Background(), segs[0], Range{}, func(r logwriter.Record) error { got = append(got, string(r.Data)); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "old-1" || got[1] != "old-2" {
		t.Fatal(got)
	}
	got = nil
	_ = Scan(context.Background(), segs[0], RangeOf(csltest.Base.Add(30*time.Second), time.Time{}), func(r logwriter.Record) error {
		got = append(got, string(r.Data))
		return nil
	})
	if len(got) != 1 || got[0] != "old-2" {
		t.Fatal("seek", got)
	}
}
