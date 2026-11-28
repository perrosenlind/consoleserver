// Package wire implements the binary AgentFrame encoding used on the agent
// stream WebSocket (/agent/v1/serial/ports/{key}/stream). The broker imports
// this package to decode agent streams.
//
// Encoding (big endian), one frame per WebSocket binary message:
//
//	u8  type   (contracts.AgentFrameRX .. contracts.AgentFrameTXEcho)
//	u64 seq
//	i64 ts_ns  (unix nanoseconds, UTC)
//	u32 len
//	len bytes payload
//
// Sequence semantics:
//
//   - Every RX, TXEcho, PortGone and PortBack frame is stored in the agent's
//     per-port ring and carries a unique, monotonically increasing seq
//     (starting at 1). Replays deliver them in original order.
//   - Gap frames are synthesised per subscriber and never stored. A Gap's seq
//     is the FIRST missing seq and its payload is a u64 count of skipped seqs,
//     so the next frame the subscriber receives has seq == gap.Seq + lost.
//   - PortGone/PortBack payloads are a short UTF-8 reason (may be empty).
//
// Stream query parameter from_seq=N is inclusive: N is the first seq wanted.
// from_seq=0 (or 1) means "everything still retained"; omitting from_seq
// means "live only" (start after the current head).
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// HeaderSize is the fixed size of a frame header in bytes.
const HeaderSize = 1 + 8 + 8 + 4

// MaxPayload bounds the payload a decoder accepts (and the encoder emits).
// Agent RX chunks are far smaller (reads are <= 64 KiB).
const MaxPayload = 1 << 20

// Frame is one decoded agent stream frame.
type Frame struct {
	Type    byte
	Seq     uint64
	TS      int64 // unix ns UTC
	Payload []byte
}

var (
	ErrShort       = errors.New("wire: short frame")
	ErrTooLarge    = errors.New("wire: payload exceeds MaxPayload")
	ErrUnknownType = errors.New("wire: unknown frame type")
	ErrTrailing    = errors.New("wire: trailing bytes after payload")
	ErrBadGap      = errors.New("wire: gap payload must be 8 bytes")
)

// ValidType reports whether t is a known frame type.
func ValidType(t byte) bool {
	return t >= contracts.AgentFrameRX && t <= contracts.AgentFrameTXEcho
}

// TypeName returns a short human-readable name for t.
func TypeName(t byte) string {
	switch t {
	case contracts.AgentFrameRX:
		return "rx"
	case contracts.AgentFrameGap:
		return "gap"
	case contracts.AgentFramePortGone:
		return "port_gone"
	case contracts.AgentFramePortBack:
		return "port_back"
	case contracts.AgentFrameTXEcho:
		return "tx_echo"
	}
	return fmt.Sprintf("unknown(%d)", t)
}

// Size returns the encoded size of f.
func (f Frame) Size() int { return HeaderSize + len(f.Payload) }

// Append appends the encoding of f to dst.
func Append(dst []byte, f Frame) ([]byte, error) {
	if !ValidType(f.Type) {
		return dst, ErrUnknownType
	}
	if len(f.Payload) > MaxPayload {
		return dst, ErrTooLarge
	}
	var h [HeaderSize]byte
	h[0] = f.Type
	binary.BigEndian.PutUint64(h[1:], f.Seq)
	binary.BigEndian.PutUint64(h[9:], uint64(f.TS))
	binary.BigEndian.PutUint32(h[17:], uint32(len(f.Payload)))
	dst = append(dst, h[:]...)
	return append(dst, f.Payload...), nil
}

// Encode returns the encoding of f in a new slice.
func Encode(f Frame) ([]byte, error) {
	return Append(make([]byte, 0, f.Size()), f)
}

// Decode decodes exactly one frame from b (one WebSocket message). The
// returned Payload aliases b.
func Decode(b []byte) (Frame, error) {
	f, n, err := DecodePrefix(b)
	if err != nil {
		return Frame{}, err
	}
	if n != len(b) {
		return Frame{}, ErrTrailing
	}
	return f, nil
}

// DecodePrefix decodes one frame from the start of b and returns the number
// of bytes consumed, for callers that concatenate frames in a byte stream.
func DecodePrefix(b []byte) (Frame, int, error) {
	if len(b) < HeaderSize {
		return Frame{}, 0, ErrShort
	}
	f := Frame{
		Type: b[0],
		Seq:  binary.BigEndian.Uint64(b[1:]),
		TS:   int64(binary.BigEndian.Uint64(b[9:])),
	}
	if !ValidType(f.Type) {
		return Frame{}, 0, ErrUnknownType
	}
	n := binary.BigEndian.Uint32(b[17:])
	if n > MaxPayload {
		return Frame{}, 0, ErrTooLarge
	}
	end := HeaderSize + int(n)
	if len(b) < end {
		return Frame{}, 0, ErrShort
	}
	f.Payload = b[HeaderSize:end:end]
	if f.Type == contracts.AgentFrameGap && n != 8 {
		return Frame{}, 0, ErrBadGap
	}
	return f, end, nil
}

// GapFrame builds a gap frame: firstMissing is the first seq not delivered,
// lost the number of seqs skipped.
func GapFrame(firstMissing, lost uint64, tsNS int64) Frame {
	p := make([]byte, 8)
	binary.BigEndian.PutUint64(p, lost)
	return Frame{Type: contracts.AgentFrameGap, Seq: firstMissing, TS: tsNS, Payload: p}
}

// GapLost returns the lost count of a gap frame.
func (f Frame) GapLost() (uint64, error) {
	if f.Type != contracts.AgentFrameGap || len(f.Payload) != 8 {
		return 0, ErrBadGap
	}
	return binary.BigEndian.Uint64(f.Payload), nil
}
