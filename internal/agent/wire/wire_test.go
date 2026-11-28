package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestRoundTrip(t *testing.T) {
	cases := []Frame{
		{Type: contracts.AgentFrameRX, Seq: 1, TS: 1700000000123456789, Payload: []byte("hello\r\n")},
		{Type: contracts.AgentFrameTXEcho, Seq: 1<<63 + 5, TS: -1, Payload: []byte{0, 1, 2, 255}},
		{Type: contracts.AgentFramePortGone, Seq: 9, TS: 0, Payload: nil},
		{Type: contracts.AgentFramePortBack, Seq: 10, TS: 42, Payload: []byte("reopened")},
		GapFrame(100, 37, 5),
	}
	for _, c := range cases {
		b, err := Encode(c)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) != c.Size() {
			t.Fatalf("size %d != %d", len(b), c.Size())
		}
		got, err := Decode(b)
		if err != nil {
			t.Fatalf("%s: %v", TypeName(c.Type), err)
		}
		if got.Type != c.Type || got.Seq != c.Seq || got.TS != c.TS || !bytes.Equal(got.Payload, c.Payload) {
			t.Fatalf("mismatch: %+v vs %+v", got, c)
		}
	}
	g, _ := Decode(mustEncode(t, GapFrame(100, 37, 5)))
	if n, err := g.GapLost(); err != nil || n != 37 {
		t.Fatalf("gap lost %d %v", n, err)
	}
}

func TestKnownEncoding(t *testing.T) {
	b := mustEncode(t, Frame{Type: contracts.AgentFrameRX, Seq: 2, TS: 3, Payload: []byte("A")})
	want := []byte{1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1, 'A'}
	if !bytes.Equal(b, want) {
		t.Fatalf("got %v", b)
	}
}

func TestDecodeErrors(t *testing.T) {
	good := mustEncode(t, Frame{Type: contracts.AgentFrameRX, Seq: 1, Payload: []byte("abc")})
	if _, err := Decode(good[:5]); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
	if _, err := Decode(good[:len(good)-1]); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
	if _, err := Decode(append(append([]byte{}, good...), 0)); !errors.Is(err, ErrTrailing) {
		t.Fatal(err)
	}
	bad := append([]byte{}, good...)
	bad[0] = 99
	if _, err := Decode(bad); !errors.Is(err, ErrUnknownType) {
		t.Fatal(err)
	}
	huge := append([]byte{}, good[:HeaderSize]...)
	binary.BigEndian.PutUint32(huge[17:], MaxPayload+1)
	if _, err := Decode(huge); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	gap := append([]byte{}, good...)
	gap[0] = contracts.AgentFrameGap
	if _, err := Decode(gap); !errors.Is(err, ErrBadGap) {
		t.Fatal(err)
	}
	if _, err := Encode(Frame{Type: 0}); !errors.Is(err, ErrUnknownType) {
		t.Fatal(err)
	}
}

func TestDecodePrefixStream(t *testing.T) {
	var buf []byte
	for i := uint64(1); i <= 3; i++ {
		var err error
		buf, err = Append(buf, Frame{Type: contracts.AgentFrameRX, Seq: i, Payload: bytes.Repeat([]byte{'x'}, int(i))})
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := uint64(1); i <= 3; i++ {
		f, n, err := DecodePrefix(buf)
		if err != nil || f.Seq != i || len(f.Payload) != int(i) {
			t.Fatalf("frame %d: %+v %v", i, f, err)
		}
		buf = buf[n:]
	}
	if len(buf) != 0 {
		t.Fatal("leftover")
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(mustEncodeF(Frame{Type: contracts.AgentFrameRX, Seq: 1, Payload: []byte("x")}))
	f.Add(mustEncodeF(GapFrame(1, 2, 3)))
	f.Fuzz(func(t *testing.T, b []byte) {
		fr, err := Decode(b)
		if err != nil {
			return
		}
		out, err := Encode(fr)
		if err != nil || !bytes.Equal(out, b) {
			t.Fatalf("re-encode mismatch: %v", err)
		}
	})
}

func mustEncode(t *testing.T, f Frame) []byte {
	t.Helper()
	b, err := Encode(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustEncodeF(f Frame) []byte {
	b, err := Encode(f)
	if err != nil {
		panic(err)
	}
	return b
}
