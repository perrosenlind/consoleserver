package pcapconv

import (
	"bufio"
	"encoding/binary"
	"io"
)

// pcapng block types and option codes.
const (
	blockSHB       = 0x0a0d0d0a
	blockIDB       = 0x00000001
	blockSPB       = 0x00000003
	blockEPB       = 0x00000006
	byteOrderMagic = 0x1a2b3c4d

	optEnd       = 0
	optComment   = 1
	optShbUserAp = 4
	optIfName    = 2
	optIfTsresol = 9
	optEpbFlags  = 2
)

// MaxInterfaces caps the number of pcapng interfaces (and Stats.Interfaces).
const MaxInterfaces = 256

// PCAPNGOptions configure a PCAPNGWriter.
type PCAPNGOptions struct {
	Nanosecond bool   // if_tsresol 9 instead of 6
	Snaplen    int    // <= 0 means DefaultMaxPacket
	UserAppl   string // shb_userappl; default "console2pcap"
}

type ifaceKey struct {
	name string
	lt   LinkType
}

// PCAPNGWriter writes a pcapng section. An interface description block is
// emitted the first time each (interface name, link type) pair is seen, so a
// FortiGate capture on "any" keeps per-interface names, link types and the
// packet direction (epb_flags).
type PCAPNGWriter struct {
	w           *bufio.Writer
	o           PCAPNGOptions
	ifaces      map[ifaceKey]uint32
	buf         []byte
	err         error
	wroteHeader bool
}

// NewPCAPNGWriter returns a writer; the section header is written lazily
// together with the first block (or on Flush).
func NewPCAPNGWriter(w io.Writer, o PCAPNGOptions) *PCAPNGWriter {
	if o.Snaplen <= 0 {
		o.Snaplen = DefaultMaxPacket
	}
	if o.UserAppl == "" {
		o.UserAppl = "console2pcap"
	}
	return &PCAPNGWriter{w: bufio.NewWriterSize(w, 64<<10), o: o, ifaces: make(map[ifaceKey]uint32)}
}

func pad4(n int) int { return (4 - n%4) % 4 }

func appendOpt(b []byte, code uint16, val []byte) []byte {
	b = binary.LittleEndian.AppendUint16(b, code)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(val)))
	b = append(b, val...)
	return append(b, make([]byte, pad4(len(val)))...)
}

func appendOptEnd(b []byte) []byte { return append(b, 0, 0, 0, 0) }

// writeBlock frames body as a block of type t.
func (nw *PCAPNGWriter) writeBlock(t uint32, body []byte) error {
	if nw.err != nil {
		return nw.err
	}
	var h [8]byte
	total := uint32(12 + len(body))
	binary.LittleEndian.PutUint32(h[0:], t)
	binary.LittleEndian.PutUint32(h[4:], total)
	nw.w.Write(h[:])
	nw.w.Write(body)
	_, nw.err = nw.w.Write(h[4:8])
	return nw.err
}

func (nw *PCAPNGWriter) header() error {
	if nw.wroteHeader {
		return nw.err
	}
	nw.wroteHeader = true
	b := binary.LittleEndian.AppendUint32(nil, byteOrderMagic)
	b = binary.LittleEndian.AppendUint16(b, 1)
	b = binary.LittleEndian.AppendUint16(b, 0)
	b = binary.LittleEndian.AppendUint64(b, 0xffffffffffffffff)
	b = appendOpt(b, optShbUserAp, []byte(nw.o.UserAppl))
	b = appendOptEnd(b)
	return nw.writeBlock(blockSHB, b)
}

func (nw *PCAPNGWriter) iface(name string, lt LinkType) (uint32, error) {
	k := ifaceKey{name, lt}
	if id, ok := nw.ifaces[k]; ok {
		return id, nil
	}
	if len(nw.ifaces) >= MaxInterfaces {
		return 0, &SkipError{Reason: SkipTooManyIfaces}
	}
	id := uint32(len(nw.ifaces))
	b := binary.LittleEndian.AppendUint16(nil, uint16(lt))
	b = binary.LittleEndian.AppendUint16(b, 0)
	b = binary.LittleEndian.AppendUint32(b, uint32(nw.o.Snaplen))
	if name != "" {
		b = appendOpt(b, optIfName, []byte(name))
	}
	res := byte(6)
	if nw.o.Nanosecond {
		res = 9
	}
	b = appendOpt(b, optIfTsresol, []byte{res})
	b = appendOptEnd(b)
	if err := nw.writeBlock(blockIDB, b); err != nil {
		return 0, err
	}
	nw.ifaces[k] = id
	return id, nil
}

// WritePacket writes p as an enhanced packet block.
func (nw *PCAPNGWriter) WritePacket(p *Packet) error {
	if err := nw.header(); err != nil {
		return err
	}
	id, err := nw.iface(p.Interface, p.LinkType)
	if err != nil {
		return err
	}
	data := p.Data
	if len(data) > nw.o.Snaplen {
		data = data[:nw.o.Snaplen]
	}
	orig := p.OrigLen
	if orig < len(p.Data) {
		orig = len(p.Data)
	}
	var ts uint64
	if nw.o.Nanosecond {
		ts = uint64(p.Time.UnixNano())
	} else {
		ts = uint64(p.Time.UnixMicro())
	}
	b := nw.buf[:0]
	b = binary.LittleEndian.AppendUint32(b, id)
	b = binary.LittleEndian.AppendUint32(b, uint32(ts>>32))
	b = binary.LittleEndian.AppendUint32(b, uint32(ts))
	b = binary.LittleEndian.AppendUint32(b, uint32(len(data)))
	b = binary.LittleEndian.AppendUint32(b, uint32(orig))
	b = append(b, data...)
	b = append(b, make([]byte, pad4(len(data)))...)
	if p.Direction != DirUnknown {
		var f [4]byte
		binary.LittleEndian.PutUint32(f[:], uint32(p.Direction)) // 1 inbound, 2 outbound
		b = appendOpt(b, optEpbFlags, f[:])
		b = appendOptEnd(b)
	}
	nw.buf = b
	return nw.writeBlock(blockEPB, b)
}

// Flush writes the section header if nothing was written yet and flushes.
func (nw *PCAPNGWriter) Flush() error {
	if err := nw.header(); err != nil {
		return err
	}
	return nw.w.Flush()
}
