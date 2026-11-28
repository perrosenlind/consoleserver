package wire

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestFrameRoundTrip(t *testing.T) {
	cases := []contracts.Frame{
		{Seq: 1, TS: 1700000000000000000, Dir: contracts.DirRX, Data: []byte("hello\xff\x00")},
		{Seq: 2, TS: 5, Dir: contracts.DirTX, Source: contracts.SourceWeb, Client: "c-1", Data: []byte("show ver\r")},
		{Seq: 3, TS: -1, Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvGap, Count: 7, Data: map[string]any{"x": "y"}}},
		{Seq: 0, TS: 0, Dir: contracts.DirRX},
	}
	for _, c := range cases {
		b, err := EncodeFrame(c)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeFrame(b)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, c) {
			t.Fatalf("round trip mismatch:\n got %#v\nwant %#v", got, c)
		}
	}
}

func TestFrameLayout(t *testing.T) {
	b, _ := EncodeFrame(contracts.Frame{Seq: 0x0102, TS: 0x03, Dir: contracts.DirTX, Source: "MCP", Client: "ab", Data: []byte{9}})
	want := []byte{2, 0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0, 3, 3, 'M', 'C', 'P', 0, 2, 'a', 'b', 0, 0, 0, 1, 9}
	if !bytes.Equal(b, want) {
		t.Fatalf("layout\n got %v\nwant %v", b, want)
	}
}

func TestFrameErrors(t *testing.T) {
	b, _ := EncodeFrame(contracts.Frame{Seq: 1, Dir: contracts.DirRX, Data: []byte("abc")})
	for i := 0; i < len(b); i++ {
		if _, err := DecodeFrame(b[:i]); err == nil {
			t.Fatalf("truncated at %d decoded", i)
		}
	}
	if _, err := DecodeFrame(append(b, 0)); !errors.Is(err, ErrTrailing) {
		t.Fatalf("want trailing, got %v", err)
	}
	bad := append([]byte(nil), b...)
	bad[0] = 9
	if _, err := DecodeFrame(bad); !errors.Is(err, ErrBadDir) {
		t.Fatalf("want bad dir, got %v", err)
	}
	if _, err := EncodeFrame(contracts.Frame{Dir: "nope"}); err == nil {
		t.Fatal("want error")
	}
}

func TestAgentFrameRoundTrip(t *testing.T) {
	cases := []AgentFrame{
		{Type: contracts.AgentFrameRX, Seq: 10, TS: 99, Data: []byte("boot\n")},
		{Type: contracts.AgentFrameGap, Seq: 11, TS: 100, Lost: 42},
		{Type: contracts.AgentFramePortGone, Seq: 12, TS: 101},
		{Type: contracts.AgentFramePortBack, Seq: 13, TS: 102},
		{Type: contracts.AgentFrameTXEcho, Seq: 14, TS: 103, Data: []byte{0xff}},
	}
	for _, c := range cases {
		b, err := AppendAgentFrame(nil, c)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeAgentFrame(b)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, c) {
			t.Fatalf("mismatch got %#v want %#v", got, c)
		}
	}
	if _, err := DecodeAgentFrame([]byte{7, 0, 0}); err == nil {
		t.Fatal("want error")
	}
	if _, err := AppendAgentFrame(nil, AgentFrame{Type: 0}); !errors.Is(err, ErrBadAgentTy) {
		t.Fatal("want bad type")
	}
}

func FuzzDecodeFrame(f *testing.F) {
	b, _ := EncodeFrame(contracts.Frame{Seq: 1, Dir: contracts.DirTX, Source: "WEB", Client: "x", Data: []byte("y")})
	f.Add(b)
	f.Fuzz(func(t *testing.T, in []byte) {
		fr, err := DecodeFrame(in)
		if err != nil {
			return
		}
		out, err := EncodeFrame(fr)
		if err != nil {
			t.Fatal(err)
		}
		if fr.Dir != contracts.DirEvent && !bytes.Equal(out, in) {
			t.Fatalf("re-encode mismatch")
		}
	})
}
