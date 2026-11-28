package brokerclient

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Wire direction bytes of the broker stream encoding (docs/02-interfaces.md §4).
const (
	wireRX    byte = 1
	wireTX    byte = 2
	wireEvent byte = 3
)

// frameHeaderMin is the size of a frame with empty source, client and payload:
// dir(1) + seq(8) + ts(8) + srclen(1) + clientlen(2) + payloadlen(4).
const frameHeaderMin = 1 + 8 + 8 + 1 + 2 + 4

// ErrShortFrame is returned when a binary message is truncated.
var ErrShortFrame = errors.New("brokerclient: truncated stream frame")

// DecodeFrame decodes one broker stream binary message (big endian):
//
//	u8 dir(1 rx,2 tx,3 event) | u64 seq | i64 ts_ns | u8 len(source) | source |
//	u16 len(client) | client | u32 len | payload
//
// For event frames the payload is a JSON contracts.SessionEvent. maxPayload
// bounds the accepted payload size (<=0 means no extra bound beyond the
// message length).
func DecodeFrame(b []byte, maxPayload int) (contracts.Frame, error) {
	var f contracts.Frame
	if len(b) < frameHeaderMin {
		return f, ErrShortFrame
	}
	dir := b[0]
	switch dir {
	case wireRX:
		f.Dir = contracts.DirRX
	case wireTX:
		f.Dir = contracts.DirTX
	case wireEvent:
		f.Dir = contracts.DirEvent
	default:
		return f, fmt.Errorf("brokerclient: unknown frame direction %d", dir)
	}
	f.Seq = binary.BigEndian.Uint64(b[1:9])
	f.TS = int64(binary.BigEndian.Uint64(b[9:17]))
	off := 17
	srcLen := int(b[off])
	off++
	if len(b) < off+srcLen+2 {
		return f, ErrShortFrame
	}
	f.Source = contracts.Source(b[off : off+srcLen])
	off += srcLen
	cliLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if len(b) < off+cliLen+4 {
		return f, ErrShortFrame
	}
	f.Client = string(b[off : off+cliLen])
	off += cliLen
	plen := binary.BigEndian.Uint32(b[off : off+4])
	off += 4
	if maxPayload > 0 && uint64(plen) > uint64(maxPayload) {
		return f, fmt.Errorf("brokerclient: frame payload %d exceeds limit %d", plen, maxPayload)
	}
	if uint64(len(b)-off) < uint64(plen) {
		return f, ErrShortFrame
	}
	if uint64(len(b)-off) != uint64(plen) {
		return f, fmt.Errorf("brokerclient: %d trailing bytes after frame", uint64(len(b)-off)-uint64(plen))
	}
	payload := b[off : off+int(plen)]
	if f.Dir == contracts.DirEvent {
		var ev contracts.SessionEvent
		if err := json.Unmarshal(payload, &ev); err != nil {
			return f, fmt.Errorf("brokerclient: bad event payload: %w", err)
		}
		f.Event = &ev
		return f, nil
	}
	if plen > 0 {
		f.Data = append([]byte(nil), payload...)
	}
	return f, nil
}
