// Package csltest writes session log fixtures with the real
// internal/broker/logwriter writer, so tests break when the on-disk format
// changes instead of silently diverging from it.
package csltest

import (
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/logwriter"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Base is a fixed fixture start time (UTC).
var Base = time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

// Write logs frames for one session under dir with the given index
// interval (<= 0: one index entry per second of log time).
func Write(t testing.TB, dir, logKey, sessionID string, idxInterval time.Duration, frames ...contracts.Frame) {
	t.Helper()
	if idxInterval <= 0 {
		idxInterval = time.Second
	}
	w, err := logwriter.New(logwriter.Options{
		Dir: dir, LogKey: logKey, SessionID: sessionID,
		IndexInterval: idxInterval, Buffer: len(frames) + 16,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range frames {
		if !w.Offer(f) {
			t.Fatal("csltest: frame dropped")
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

// RX returns an RX frame at Base+off.
func RX(off time.Duration, s string) contracts.Frame {
	return contracts.Frame{TS: Base.Add(off).UnixNano(), Dir: contracts.DirRX, Data: []byte(s)}
}

// TX returns a TX frame at Base+off from src.
func TX(off time.Duration, src contracts.Source, s string) contracts.Frame {
	return contracts.Frame{TS: Base.Add(off).UnixNano(), Dir: contracts.DirTX, Source: src, Client: "c1", Data: []byte(s)}
}

// Event returns an event frame at Base+off.
func Event(off time.Duration, typ contracts.SessionEventType, msg string) contracts.Frame {
	return contracts.Frame{TS: Base.Add(off).UnixNano(), Dir: contracts.DirEvent,
		Event: &contracts.SessionEvent{Type: typ, Message: msg}}
}
