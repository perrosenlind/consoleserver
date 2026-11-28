// Package wire implements the binary encodings used on the broker's internal
// streams (docs/02-interfaces.md §4) and on the host agent's port stream
// (internal/contracts/agent.go). It has no dependencies beyond contracts and is
// meant to be imported by the app (broker stream client) as well.
//
// Broker stream frame (big endian):
//
//	u8  dir      (1 rx, 2 tx, 3 event)
//	u64 seq
//	i64 ts_ns
//	u8  len(source) | source
//	u16 len(client) | client
//	u32 len         | payload   (events: JSON contracts.SessionEvent)
//
// Agent stream frame (big endian):
//
//	u8 type | u64 seq | i64 ts_ns | u32 len | payload   (gap payload: u64 lost)
package wire

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// RingEpochHeader is the agent port-stream response header carrying the
// agent ring epoch (a random id per agent ring instance; it changes when
// the agent restarts and its seqs are reset).
const RingEpochHeader = "X-CSD-Ring-Epoch"

// Wire direction codes.
const (
	DirRX    byte = 1
	DirTX    byte = 2
	DirEvent byte = 3
)

// EvTXRejected is a broker-local session event type delivered (unsequenced,
// seq 0) on a stream connection whose client→server TX was rejected by the
// TX mode or policy pipeline. Details are in Event.Data ("code", "rule_id").
const EvTXRejected contracts.SessionEventType = "tx_rejected"

// MaxPayload bounds a single decoded payload (defensive limit).
const MaxPayload = 4 << 20

// FrameHeaderLen is the fixed part of a broker frame (without source/client/payload).
const FrameHeaderLen = 1 + 8 + 8 + 1 + 2 + 4

var (
	ErrShort      = errors.New("wire: short frame")
	ErrBadDir     = errors.New("wire: unknown direction")
	ErrTooLarge   = errors.New("wire: field too large")
	ErrTrailing   = errors.New("wire: trailing bytes")
	ErrBadAgentTy = errors.New("wire: unknown agent frame type")
)

func dirCode(d contracts.Direction) (byte, error) {
	switch d {
	case contracts.DirRX:
		return DirRX, nil
	case contracts.DirTX:
		return DirTX, nil
	case contracts.DirEvent:
		return DirEvent, nil
	}
	return 0, fmt.Errorf("%w: %q", ErrBadDir, d)
}

func dirFromCode(b byte) (contracts.Direction, error) {
	switch b {
	case DirRX:
		return contracts.DirRX, nil
	case DirTX:
		return contracts.DirTX, nil
	case DirEvent:
		return contracts.DirEvent, nil
	}
	return "", fmt.Errorf("%w: %d", ErrBadDir, b)
}

// AppendFrame appends the binary encoding of f to dst.
func AppendFrame(dst []byte, f contracts.Frame) ([]byte, error) {
	dc, err := dirCode(f.Dir)
	if err != nil {
		return dst, err
	}
	if len(f.Source) > 0xFF || len(f.Client) > 0xFFFF {
		return dst, ErrTooLarge
	}
	payload := f.Data
	if f.Dir == contracts.DirEvent {
		ev := f.Event
		if ev == nil {
			ev = &contracts.SessionEvent{}
		}
		payload, err = json.Marshal(ev)
		if err != nil {
			return dst, err
		}
	}
	if len(payload) > MaxPayload {
		return dst, ErrTooLarge
	}
	dst = append(dst, dc)
	dst = binary.BigEndian.AppendUint64(dst, f.Seq)
	dst = binary.BigEndian.AppendUint64(dst, uint64(f.TS))
	dst = append(dst, byte(len(f.Source)))
	dst = append(dst, f.Source...)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(f.Client)))
	dst = append(dst, f.Client...)
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(payload)))
	dst = append(dst, payload...)
	return dst, nil
}

// EncodeFrame returns the binary encoding of f.
func EncodeFrame(f contracts.Frame) ([]byte, error) {
	n := FrameHeaderLen + len(f.Source) + len(f.Client) + len(f.Data)
	if f.Dir == contracts.DirEvent {
		n += 128
	}
	return AppendFrame(make([]byte, 0, n), f)
}

// DecodeFrame decodes exactly one broker frame from b. The returned frame's
// Data does not alias b.
func DecodeFrame(b []byte) (contracts.Frame, error) {
	var f contracts.Frame
	if len(b) < FrameHeaderLen {
		return f, ErrShort
	}
	dir, err := dirFromCode(b[0])
	if err != nil {
		return f, err
	}
	f.Dir = dir
	f.Seq = binary.BigEndian.Uint64(b[1:9])
	f.TS = int64(binary.BigEndian.Uint64(b[9:17]))
	p := 17
	sl := int(b[p])
	p++
	if len(b) < p+sl+2 {
		return f, ErrShort
	}
	f.Source = contracts.Source(b[p : p+sl])
	p += sl
	cl := int(binary.BigEndian.Uint16(b[p:]))
	p += 2
	if len(b) < p+cl+4 {
		return f, ErrShort
	}
	f.Client = string(b[p : p+cl])
	p += cl
	pl := int(binary.BigEndian.Uint32(b[p:]))
	p += 4
	if pl > MaxPayload {
		return f, ErrTooLarge
	}
	if len(b) < p+pl {
		return f, ErrShort
	}
	if len(b) > p+pl {
		return f, ErrTrailing
	}
	payload := b[p : p+pl]
	if dir == contracts.DirEvent {
		var ev contracts.SessionEvent
		if err := json.Unmarshal(payload, &ev); err != nil {
			return f, fmt.Errorf("wire: event payload: %w", err)
		}
		f.Event = &ev
	} else if pl > 0 {
		f.Data = append([]byte(nil), payload...)
	}
	return f, nil
}

// AgentFrame is one decoded frame of the host agent port stream.
type AgentFrame struct {
	Type byte // contracts.AgentFrame*
	Seq  uint64
	TS   int64
	Data []byte // RX / TX echo payload
	Lost uint64 // gap frames only
}

// AgentHeaderLen is the fixed agent frame header length.
const AgentHeaderLen = 1 + 8 + 8 + 4

// AppendAgentFrame appends the agent encoding of f to dst. For gap frames the
// payload is the u64 Lost count (Data is ignored).
func AppendAgentFrame(dst []byte, f AgentFrame) ([]byte, error) {
	if f.Type < contracts.AgentFrameRX || f.Type > contracts.AgentFrameTXEcho {
		return dst, ErrBadAgentTy
	}
	payload := f.Data
	if f.Type == contracts.AgentFrameGap {
		payload = binary.BigEndian.AppendUint64(nil, f.Lost)
	}
	if len(payload) > MaxPayload {
		return dst, ErrTooLarge
	}
	dst = append(dst, f.Type)
	dst = binary.BigEndian.AppendUint64(dst, f.Seq)
	dst = binary.BigEndian.AppendUint64(dst, uint64(f.TS))
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(payload)))
	return append(dst, payload...), nil
}

// DecodeAgentFrame decodes exactly one agent frame. Data does not alias b.
func DecodeAgentFrame(b []byte) (AgentFrame, error) {
	var f AgentFrame
	if len(b) < AgentHeaderLen {
		return f, ErrShort
	}
	f.Type = b[0]
	if f.Type < contracts.AgentFrameRX || f.Type > contracts.AgentFrameTXEcho {
		return f, ErrBadAgentTy
	}
	f.Seq = binary.BigEndian.Uint64(b[1:9])
	f.TS = int64(binary.BigEndian.Uint64(b[9:17]))
	pl := int(binary.BigEndian.Uint32(b[17:21]))
	if pl > MaxPayload {
		return f, ErrTooLarge
	}
	if len(b) < AgentHeaderLen+pl {
		return f, ErrShort
	}
	if len(b) > AgentHeaderLen+pl {
		return f, ErrTrailing
	}
	payload := b[AgentHeaderLen:]
	if f.Type == contracts.AgentFrameGap {
		if pl >= 8 {
			f.Lost = binary.BigEndian.Uint64(payload[:8])
		}
		return f, nil
	}
	if pl > 0 {
		f.Data = append([]byte(nil), payload...)
	}
	return f, nil
}
