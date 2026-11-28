package brokerclient

import (
	"encoding/binary"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// encodeFrame is the test-side encoder of the documented broker stream format.
func encodeFrame(t testing.TB, f contracts.Frame) []byte {
	t.Helper()
	var dir byte
	payload := f.Data
	switch f.Dir {
	case contracts.DirRX:
		dir = wireRX
	case contracts.DirTX:
		dir = wireTX
	case contracts.DirEvent:
		dir = wireEvent
		b, err := json.Marshal(f.Event)
		if err != nil {
			t.Fatal(err)
		}
		payload = b
	default:
		t.Fatalf("bad dir %q", f.Dir)
	}
	b := make([]byte, 0, frameHeaderMin+len(f.Source)+len(f.Client)+len(payload))
	b = append(b, dir)
	b = binary.BigEndian.AppendUint64(b, f.Seq)
	b = binary.BigEndian.AppendUint64(b, uint64(f.TS))
	b = append(b, byte(len(f.Source)))
	b = append(b, f.Source...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(f.Client)))
	b = append(b, f.Client...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(payload)))
	b = append(b, payload...)
	return b
}

func TestFrameRoundTrip(t *testing.T) {
	cases := []contracts.Frame{
		{Seq: 1, TS: 1700000000000000001, Dir: contracts.DirRX, Data: []byte("login: ")},
		{Seq: 2, TS: -5, Dir: contracts.DirTX, Source: contracts.SourceMCP, Client: "mcp-1", Data: []byte("admin\r")},
		{Seq: 3, TS: 7, Dir: contracts.DirRX},
		{Seq: 1 << 62, TS: 9, Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvGap, Count: 12, Message: "lost"}},
		{Seq: 5, TS: 9, Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvLockChanged, Data: map[string]any{"holder": "c1"}}},
	}
	for _, want := range cases {
		got, err := DecodeFrame(encodeFrame(t, want), 1<<20)
		if err != nil {
			t.Fatalf("decode %+v: %v", want, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", got, want)
		}
	}
}

func TestDecodeFrameErrors(t *testing.T) {
	good := encodeFrame(t, contracts.Frame{Seq: 1, Dir: contracts.DirTX, Source: "WEB", Client: "c", Data: []byte("abc")})
	for i := 0; i < len(good); i++ {
		if _, err := DecodeFrame(good[:i], 0); err == nil {
			t.Fatalf("truncated at %d: expected error", i)
		}
	}
	if _, err := DecodeFrame(append(append([]byte(nil), good...), 0), 0); err == nil {
		t.Fatal("trailing bytes accepted")
	}
	bad := append([]byte(nil), good...)
	bad[0] = 9
	if _, err := DecodeFrame(bad, 0); err == nil {
		t.Fatal("bad dir accepted")
	}
	if _, err := DecodeFrame(good, 2); err == nil {
		t.Fatal("payload limit not enforced")
	}
	ev := encodeFrame(t, contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: "x"}})
	ev[len(ev)-1] = '!'
	if _, err := DecodeFrame(ev, 0); err == nil {
		t.Fatal("bad event json accepted")
	}
}
