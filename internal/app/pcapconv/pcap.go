package pcapconv

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
)

// Classic libpcap magic numbers (written little-endian).
const (
	pcapMagicMicro = 0xa1b2c3d4
	pcapMagicNano  = 0xa1b23c4d
)

// PCAPWriter writes classic libpcap files with a single link type. Packets
// of another link type are converted with ConvertLink.
type PCAPWriter struct {
	w        *bufio.Writer
	lt       LinkType
	nano     bool
	snaplen  int
	buf      []byte
	hdr      [16]byte
	converts int
}

// NewPCAPWriter writes the global header and returns the writer. snaplen <= 0
// means DefaultMaxPacket.
func NewPCAPWriter(w io.Writer, lt LinkType, nano bool, snaplen int) (*PCAPWriter, error) {
	switch lt {
	case LinkTypeEthernet, LinkTypeRaw, LinkTypeLinuxSLL:
	default:
		return nil, fmt.Errorf("pcapconv: unsupported link type %v", lt)
	}
	if snaplen <= 0 {
		snaplen = DefaultMaxPacket
	}
	pw := &PCAPWriter{w: bufio.NewWriterSize(w, 64<<10), lt: lt, nano: nano, snaplen: snaplen}
	var h [24]byte
	magic := uint32(pcapMagicMicro)
	if nano {
		magic = pcapMagicNano
	}
	binary.LittleEndian.PutUint32(h[0:], magic)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	// thiszone, sigfigs = 0
	binary.LittleEndian.PutUint32(h[16:], uint32(snaplen))
	binary.LittleEndian.PutUint32(h[20:], uint32(lt))
	if _, err := pw.w.Write(h[:]); err != nil {
		return nil, err
	}
	return pw, nil
}

// LinkType returns the file's link type.
func (pw *PCAPWriter) LinkType() LinkType { return pw.lt }

// Conversions returns how many packets had their link header converted.
func (pw *PCAPWriter) Conversions() int { return pw.converts }

// WritePacket writes p, converting it to the file's link type if needed.
func (pw *PCAPWriter) WritePacket(p *Packet) error {
	data := p.Data
	orig := p.OrigLen
	if orig < len(p.Data) {
		orig = len(p.Data)
	}
	if p.LinkType != pw.lt {
		out, ok := ConvertLink(pw.buf, p, pw.lt)
		if !ok {
			return &SkipError{Reason: SkipUnconvertible}
		}
		pw.buf = out
		orig += len(out) - len(p.Data)
		data = out
		pw.converts++
	}
	if len(data) > pw.snaplen {
		data = data[:pw.snaplen]
	}
	ts := p.Time
	frac := uint32(ts.Nanosecond())
	if !pw.nano {
		frac /= 1000
	}
	binary.LittleEndian.PutUint32(pw.hdr[0:], uint32(ts.Unix()))
	binary.LittleEndian.PutUint32(pw.hdr[4:], frac)
	binary.LittleEndian.PutUint32(pw.hdr[8:], uint32(len(data)))
	binary.LittleEndian.PutUint32(pw.hdr[12:], uint32(orig))
	if _, err := pw.w.Write(pw.hdr[:]); err != nil {
		return err
	}
	_, err := pw.w.Write(data)
	return err
}

// Flush flushes buffered output.
func (pw *PCAPWriter) Flush() error { return pw.w.Flush() }
