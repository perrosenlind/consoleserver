package csltest

import (
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/logwriter"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestWrite(t *testing.T) {
	dir := t.TempDir()
	Write(t, dir, "owner", "sid", 0,
		RX(0, "hello"), TX(time.Second, contracts.SourceWeb, "cmd\r"), Event(2*time.Second, contracts.EvBookmark, "bm"))
	var recs []logwriter.Record
	err := logwriter.Read(dir, "owner", "sid", time.Time{}, time.Time{}, func(r logwriter.Record) error {
		recs = append(recs, r)
		return nil
	})
	if err != nil || len(recs) != 3 {
		t.Fatalf("recs = %+v, %v", recs, err)
	}
	if string(recs[0].Data) != "hello" || recs[1].Source != contracts.SourceWeb || recs[2].Event.Message != "bm" {
		t.Fatalf("recs = %+v", recs)
	}
}

type fakeTB struct {
	testing.TB
	failed bool
}

type fatalPanic struct{}

func (f *fakeTB) Helper()           {}
func (f *fakeTB) Fatal(args ...any) { f.failed = true; panic(fatalPanic{}) }

func TestWriteFailsOnBadOptions(t *testing.T) {
	f := &fakeTB{TB: t}
	func() {
		defer func() {
			if r := recover(); r != nil {
				if _, ok := r.(fatalPanic); !ok {
					panic(r)
				}
			}
		}()
		Write(f, "", "owner", "sid", 0)
	}()
	if !f.failed {
		t.Fatal("expected Fatal for empty dir")
	}
}
