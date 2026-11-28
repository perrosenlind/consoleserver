package logwriter

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// On-disk formats (docs/12-storage.md §4.2).
//
// CSL1 (legacy, read and appended-to only): "CSL1" then records
//
//	i64 ts_ns | u8 dir | u8 len + source | u16 len + client | u32 len + bytes
//
// CSL2 (written for every new file): "CSL2" then framed records
//
//	u32 sync (0xC5D1A7E2) | u32 body_len | u32 crc32c(body) |
//	body: i64 ts_ns | u64 seq | u8 dir | u8 len + source | u16 len + client | u32 len + bytes
//
// The sync word, the bounded length and the Castagnoli CRC let a reader
// resynchronise after a torn or corrupt record: it scans forward for the
// next sync word whose record checks out, and reports the skipped bytes as
// a synthetic EvGap record (Data reason "log_corrupt").
const (
	MagicV1 = "CSL1"
	MagicV2 = "CSL2"
	// Magic is the header of newly written files (4 bytes, like MagicV1).
	Magic = MagicV2

	syncWord     uint32 = 0xC5D1A7E2
	v2HeaderLen         = 12 // sync, body_len, crc
	v2MinBody           = 8 + 8 + 1 + 1 + 2 + 4
	maxBodyV2           = 16 << 20
	maxPayloadV1        = 64 << 20

	// ReasonLogCorrupt marks a synthetic gap for unreadable log bytes.
	ReasonLogCorrupt = "log_corrupt"
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// ValidMagic reports whether b starts with a known .csl header.
func ValidMagic(b []byte) bool {
	return len(b) >= 4 && (string(b[:4]) == MagicV1 || string(b[:4]) == MagicV2)
}

func dirByte(d contracts.Direction) byte {
	switch d {
	case contracts.DirRX:
		return 1
	case contracts.DirTX:
		return 2
	}
	return 3
}

func dirOf(b byte) contracts.Direction {
	switch b {
	case 1:
		return contracts.DirRX
	case 2:
		return contracts.DirTX
	}
	return contracts.DirEvent
}

func framePayload(f contracts.Frame) (payload []byte, src, cl string) {
	payload = f.Data
	if f.Dir == contracts.DirEvent {
		ev := f.Event
		if ev == nil {
			ev = &contracts.SessionEvent{}
		}
		payload, _ = json.Marshal(ev)
	}
	src = string(f.Source)
	if len(src) > 0xFF {
		src = src[:0xFF]
	}
	cl = f.Client
	if len(cl) > 0xFFFF {
		cl = cl[:0xFFFF]
	}
	return payload, src, cl
}

// encodeRecordV1 appends a CSL1 record.
func encodeRecordV1(dst []byte, f contracts.Frame) []byte {
	payload, src, cl := framePayload(f)
	dst = binary.BigEndian.AppendUint64(dst, uint64(f.TS))
	dst = append(dst, dirByte(f.Dir))
	dst = append(dst, byte(len(src)))
	dst = append(dst, src...)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(cl)))
	dst = append(dst, cl...)
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(payload)))
	return append(dst, payload...)
}

// encodeRecord appends a CSL2 record (the current format).
func encodeRecord(dst []byte, f contracts.Frame) []byte {
	payload, src, cl := framePayload(f)
	if len(payload) > maxBodyV2-v2MinBody-len(src)-len(cl) {
		payload = payload[:maxBodyV2-v2MinBody-len(src)-len(cl)]
	}
	start := len(dst)
	dst = binary.BigEndian.AppendUint32(dst, syncWord)
	dst = append(dst, 0, 0, 0, 0, 0, 0, 0, 0) // body_len, crc (filled below)
	body := len(dst)
	dst = binary.BigEndian.AppendUint64(dst, uint64(f.TS))
	dst = binary.BigEndian.AppendUint64(dst, f.Seq)
	dst = append(dst, dirByte(f.Dir))
	dst = append(dst, byte(len(src)))
	dst = append(dst, src...)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(cl)))
	dst = append(dst, cl...)
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(payload)))
	dst = append(dst, payload...)
	binary.BigEndian.PutUint32(dst[start+4:], uint32(len(dst)-body))
	binary.BigEndian.PutUint32(dst[start+8:], crc32.Checksum(dst[body:], castagnoli))
	return dst
}

// parseBodyV2 decodes a CRC-checked CSL2 body.
func parseBodyV2(b []byte) (Record, bool) {
	var rec Record
	if len(b) < v2MinBody {
		return rec, false
	}
	rec.TS = int64(binary.BigEndian.Uint64(b[0:]))
	rec.Seq = binary.BigEndian.Uint64(b[8:])
	rec.Dir = dirOf(b[16])
	sl := int(b[17])
	p := 18
	if len(b) < p+sl+2 {
		return rec, false
	}
	rec.Source = contracts.Source(b[p : p+sl])
	p += sl
	cl := int(binary.BigEndian.Uint16(b[p:]))
	p += 2
	if len(b) < p+cl+4 {
		return rec, false
	}
	rec.Client = string(b[p : p+cl])
	p += cl
	pl := int(binary.BigEndian.Uint32(b[p:]))
	p += 4
	if len(b) != p+pl {
		return rec, false
	}
	setPayload(&rec, append([]byte(nil), b[p:]...))
	return rec, true
}

func setPayload(rec *Record, payload []byte) {
	if rec.Dir == contracts.DirEvent {
		var ev contracts.SessionEvent
		if json.Unmarshal(payload, &ev) == nil {
			rec.Event = &ev
		} else {
			rec.Event = &contracts.SessionEvent{}
		}
	} else if len(payload) > 0 {
		rec.Data = payload
	}
}

// errTruncated marks an incomplete trailing record (e.g. after a crash).
var errTruncated = errors.New("logwriter: truncated record")

// decoder iterates the records after a .csl header. pos is the stream
// offset (relative to where the decoder started) just past the last good
// record returned.
type decoder interface {
	next() (Record, error) // io.EOF at the end (a truncated tail ends cleanly)
	goodEnd() int64
}

func newDecoder(r io.Reader, magic string) decoder {
	if magic == MagicV1 {
		return &v1dec{r: bufio.NewReaderSize(r, 64<<10)}
	}
	return &v2dec{r: r}
}

// --- CSL1 --------------------------------------------------------------------

type v1dec struct {
	r   *bufio.Reader
	end int64
}

func (d *v1dec) goodEnd() int64 { return d.end }

func (d *v1dec) next() (Record, error) {
	rec, n, err := readRecordV1(d.r)
	if err != nil {
		return rec, io.EOF
	}
	d.end += int64(n)
	return rec, nil
}

func readRecordV1(r *bufio.Reader) (Record, int, error) {
	var rec Record
	var hdr [10]byte
	n, err := io.ReadFull(r, hdr[:])
	if err != nil {
		if err == io.EOF && n == 0 {
			return rec, 0, io.EOF
		}
		return rec, 0, errTruncated
	}
	total := 10
	rec.TS = int64(binary.BigEndian.Uint64(hdr[:8]))
	rec.Dir = dirOf(hdr[8])
	sl := int(hdr[9])
	buf := make([]byte, sl+2)
	if _, err := io.ReadFull(r, buf); err != nil {
		return rec, 0, errTruncated
	}
	rec.Source = contracts.Source(buf[:sl])
	cl := int(binary.BigEndian.Uint16(buf[sl:]))
	total += sl + 2
	buf = make([]byte, cl+4)
	if _, err := io.ReadFull(r, buf); err != nil {
		return rec, 0, errTruncated
	}
	rec.Client = string(buf[:cl])
	pl := int(binary.BigEndian.Uint32(buf[cl:]))
	total += cl + 4
	if pl > maxPayloadV1 {
		return rec, 0, errTruncated
	}
	payload := make([]byte, pl)
	if _, err := io.ReadFull(r, payload); err != nil {
		return rec, 0, errTruncated
	}
	total += pl
	setPayload(&rec, payload)
	return rec, total, nil
}

// --- CSL2 --------------------------------------------------------------------

type v2dec struct {
	r       io.Reader
	buf     []byte // window; buf[start:] is unconsumed
	start   int
	eof     bool
	base    int64 // stream offset of buf[0]
	end     int64 // stream offset after the last good record
	skipped int64 // bytes skipped since the last good record
	pending *Record
}

func (d *v2dec) goodEnd() int64 { return d.end }

// fill makes at least n unconsumed bytes available; false at EOF.
func (d *v2dec) fill(n int) bool {
	for len(d.buf)-d.start < n {
		if d.eof {
			return false
		}
		if d.start > 0 && d.start >= len(d.buf)/2 {
			copy(d.buf, d.buf[d.start:])
			d.base += int64(d.start)
			d.buf = d.buf[:len(d.buf)-d.start]
			d.start = 0
		}
		want := n - (len(d.buf) - d.start)
		if want < 64<<10 {
			want = 64 << 10
		}
		old := len(d.buf)
		if cap(d.buf)-old < want {
			nb := make([]byte, old, old+want)
			copy(nb, d.buf)
			d.buf = nb
		}
		m, err := d.r.Read(d.buf[old : old+want])
		d.buf = d.buf[:old+m]
		if err != nil {
			d.eof = true
		}
	}
	return true
}

func (d *v2dec) skip(n int) {
	d.start += n
	d.skipped += int64(n)
}

func (d *v2dec) next() (Record, error) {
	if d.pending != nil {
		rec := *d.pending
		d.pending = nil
		return rec, nil
	}
	for {
		if !d.fill(4) {
			return Record{}, io.EOF // clean end, or a torn tail
		}
		w := d.buf[d.start:]
		if binary.BigEndian.Uint32(w) != syncWord {
			d.skip(1)
			continue
		}
		if !d.fill(v2HeaderLen) {
			return Record{}, io.EOF
		}
		w = d.buf[d.start:]
		bl := int(binary.BigEndian.Uint32(w[4:]))
		if bl < v2MinBody || bl > maxBodyV2 {
			d.skip(1)
			continue
		}
		if !d.fill(v2HeaderLen + bl) {
			// Not enough bytes: either a torn tail or a corrupt length
			// near the end. Look for another sync word in what is left.
			if d.syncAhead() {
				d.skip(1)
				continue
			}
			return Record{}, io.EOF
		}
		w = d.buf[d.start:]
		body := w[v2HeaderLen : v2HeaderLen+bl]
		rec, ok := parseBodyV2(body)
		if !ok || crc32.Checksum(body, castagnoli) != binary.BigEndian.Uint32(w[8:]) {
			d.skip(1)
			continue
		}
		d.start += v2HeaderLen + bl
		d.end = d.base + int64(d.start)
		if d.skipped > 0 {
			gap := Record{TS: rec.TS, Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvGap,
				Message: "unreadable log bytes skipped", Data: map[string]any{"reason": ReasonLogCorrupt, "bytes": d.skipped}}}
			d.skipped = 0
			d.pending = &rec
			return gap, nil
		}
		return rec, nil
	}
}

// syncAhead reports whether another sync word follows the current one in
// the remaining (EOF-bounded) buffer.
func (d *v2dec) syncAhead() bool {
	w := d.buf[d.start:]
	for i := 1; i+4 <= len(w); i++ {
		if binary.BigEndian.Uint32(w[i:]) == syncWord {
			return true
		}
	}
	return false
}
