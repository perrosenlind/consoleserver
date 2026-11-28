package pcapconv

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

// ErrBadCapture is returned for malformed capture files.
var ErrBadCapture = errors.New("pcapconv: malformed capture file")

// maxBlock bounds a single pcap record or pcapng block when reading.
const maxBlock = 16 << 20

// Reader reads classic pcap (either byte order, µs/ns) and pcapng files.
// It exists to verify the writers and for tools; it is not a full pcapng
// implementation (SHB, IDB, EPB and SPB are understood, other blocks skipped).
type Reader struct {
	r      *bufio.Reader
	ng     bool
	bo     binary.ByteOrder
	nano   bool
	lt     LinkType
	ifaces []ngIface
	buf    []byte
}

type ngIface struct {
	name   string
	lt     LinkType
	tsUnit uint64 // units per second
}

// NewReader reads the file header and returns a Reader.
func NewReader(r io.Reader) (*Reader, error) {
	rd := &Reader{r: bufio.NewReader(r)}
	head, err := rd.r.Peek(4)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadCapture, err)
	}
	if binary.LittleEndian.Uint32(head) == blockSHB {
		rd.ng = true
		return rd, nil
	}
	var h [24]byte
	if _, err := io.ReadFull(rd.r, h[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadCapture, err)
	}
	switch {
	case binary.LittleEndian.Uint32(h[:]) == pcapMagicMicro:
		rd.bo = binary.LittleEndian
	case binary.LittleEndian.Uint32(h[:]) == pcapMagicNano:
		rd.bo, rd.nano = binary.LittleEndian, true
	case binary.BigEndian.Uint32(h[:]) == pcapMagicMicro:
		rd.bo = binary.BigEndian
	case binary.BigEndian.Uint32(h[:]) == pcapMagicNano:
		rd.bo, rd.nano = binary.BigEndian, true
	default:
		return nil, fmt.Errorf("%w: unknown magic", ErrBadCapture)
	}
	rd.lt = LinkType(rd.bo.Uint32(h[20:]))
	return rd, nil
}

// IsPCAPNG reports whether the file is pcapng.
func (rd *Reader) IsPCAPNG() bool { return rd.ng }

// Nanosecond reports whether a classic file uses nanosecond timestamps.
func (rd *Reader) Nanosecond() bool { return rd.nano }

// LinkType returns the classic file's link type (0 for pcapng).
func (rd *Reader) LinkType() LinkType { return rd.lt }

// Next returns the next packet or io.EOF. Data is a fresh slice.
func (rd *Reader) Next() (*Packet, error) {
	if rd.ng {
		return rd.nextNG()
	}
	var h [16]byte
	if _, err := io.ReadFull(rd.r, h[:]); err != nil {
		if err == io.ErrUnexpectedEOF {
			return nil, fmt.Errorf("%w: short record header", ErrBadCapture)
		}
		return nil, err
	}
	incl := rd.bo.Uint32(h[8:])
	if incl > maxBlock {
		return nil, fmt.Errorf("%w: record too large", ErrBadCapture)
	}
	data := make([]byte, incl)
	if _, err := io.ReadFull(rd.r, data); err != nil {
		return nil, fmt.Errorf("%w: short record", ErrBadCapture)
	}
	frac := int64(rd.bo.Uint32(h[4:]))
	if !rd.nano {
		frac *= 1000
	}
	return &Packet{
		Time:     time.Unix(int64(rd.bo.Uint32(h[0:])), frac).UTC(),
		LinkType: rd.lt,
		Data:     data,
		OrigLen:  int(rd.bo.Uint32(h[12:])),
	}, nil
}

// Interfaces returns the pcapng interfaces seen so far as name/linktype.
func (rd *Reader) Interfaces() []Packet {
	out := make([]Packet, len(rd.ifaces))
	for i, f := range rd.ifaces {
		out[i] = Packet{Interface: f.name, LinkType: f.lt}
	}
	return out
}

func (rd *Reader) nextNG() (*Packet, error) {
	for {
		var h [8]byte
		if _, err := io.ReadFull(rd.r, h[:]); err != nil {
			if err == io.ErrUnexpectedEOF {
				return nil, fmt.Errorf("%w: short block header", ErrBadCapture)
			}
			return nil, err
		}
		t := binary.LittleEndian.Uint32(h[0:])
		if t == blockSHB {
			// Byte order is determined by the BOM; only little-endian is
			// produced by us, but detect big-endian too.
			bom, err := rd.r.Peek(4)
			if err != nil {
				return nil, fmt.Errorf("%w: short SHB", ErrBadCapture)
			}
			switch {
			case binary.LittleEndian.Uint32(bom) == byteOrderMagic:
				rd.bo = binary.LittleEndian
			case binary.BigEndian.Uint32(bom) == byteOrderMagic:
				rd.bo = binary.BigEndian
			default:
				return nil, fmt.Errorf("%w: bad byte-order magic", ErrBadCapture)
			}
			rd.ifaces = rd.ifaces[:0]
		}
		if rd.bo == nil {
			return nil, fmt.Errorf("%w: block before section header", ErrBadCapture)
		}
		t = rd.bo.Uint32(h[0:])
		total := rd.bo.Uint32(h[4:])
		if total < 12 || total%4 != 0 || total > maxBlock {
			return nil, fmt.Errorf("%w: bad block length %d", ErrBadCapture, total)
		}
		if cap(rd.buf) < int(total-8) {
			rd.buf = make([]byte, total-8)
		}
		body := rd.buf[:total-8]
		if _, err := io.ReadFull(rd.r, body); err != nil {
			return nil, fmt.Errorf("%w: short block", ErrBadCapture)
		}
		if rd.bo.Uint32(body[len(body)-4:]) != total {
			return nil, fmt.Errorf("%w: trailing block length mismatch", ErrBadCapture)
		}
		body = body[:len(body)-4]
		switch t {
		case blockIDB:
			if len(body) < 8 {
				return nil, fmt.Errorf("%w: short IDB", ErrBadCapture)
			}
			f := ngIface{lt: LinkType(rd.bo.Uint16(body[0:])), tsUnit: 1e6}
			err := rd.opts(body[8:], func(code uint16, v []byte) {
				switch code {
				case optIfName:
					f.name = string(v)
				case optIfTsresol:
					if len(v) == 1 {
						f.tsUnit = tsUnit(v[0])
					}
				}
			})
			if err != nil {
				return nil, err
			}
			rd.ifaces = append(rd.ifaces, f)
		case blockEPB:
			if len(body) < 20 {
				return nil, fmt.Errorf("%w: short EPB", ErrBadCapture)
			}
			id := rd.bo.Uint32(body[0:])
			if int(id) >= len(rd.ifaces) {
				return nil, fmt.Errorf("%w: EPB for undefined interface %d", ErrBadCapture, id)
			}
			f := rd.ifaces[id]
			ts := uint64(rd.bo.Uint32(body[4:]))<<32 | uint64(rd.bo.Uint32(body[8:]))
			caplen := int(rd.bo.Uint32(body[12:]))
			if 20+caplen > len(body) {
				return nil, fmt.Errorf("%w: EPB caplen exceeds block", ErrBadCapture)
			}
			p := &Packet{
				Time:      time.Unix(int64(ts/f.tsUnit), int64(ts%f.tsUnit*1e9/f.tsUnit)).UTC(),
				Interface: f.name,
				LinkType:  f.lt,
				Data:      append([]byte(nil), body[20:20+caplen]...),
				OrigLen:   int(rd.bo.Uint32(body[16:])),
			}
			err := rd.opts(body[20+caplen+pad4(caplen):], func(code uint16, v []byte) {
				if code == optEpbFlags && len(v) == 4 {
					p.Direction = Direction(rd.bo.Uint32(v) & 3)
				}
			})
			if err != nil {
				return nil, err
			}
			return p, nil
		case blockSPB:
			if len(body) < 4 || len(rd.ifaces) == 0 {
				return nil, fmt.Errorf("%w: bad SPB", ErrBadCapture)
			}
			f := rd.ifaces[0]
			data := body[4:]
			if ol := int(rd.bo.Uint32(body)); ol < len(data) {
				data = data[:ol]
			}
			return &Packet{Interface: f.name, LinkType: f.lt, OrigLen: int(rd.bo.Uint32(body)), Data: append([]byte(nil), data...)}, nil
		}
	}
}

// tsUnit converts an if_tsresol value to units per second.
func tsUnit(v byte) uint64 {
	u := uint64(1)
	n := int(v & 0x7f)
	base := uint64(10)
	if v&0x80 != 0 {
		base = 2
	}
	for i := 0; i < n && u < 1e18; i++ {
		u *= base
	}
	return u
}

func (rd *Reader) opts(b []byte, fn func(code uint16, v []byte)) error {
	for len(b) >= 4 {
		code, l := rd.bo.Uint16(b[0:]), int(rd.bo.Uint16(b[2:]))
		if code == optEnd {
			return nil
		}
		if 4+l > len(b) {
			return fmt.Errorf("%w: option overruns block", ErrBadCapture)
		}
		fn(code, b[4:4+l])
		n := 4 + l + pad4(l)
		if n > len(b) {
			n = len(b)
		}
		b = b[n:]
	}
	return nil
}
