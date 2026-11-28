package pcap

import (
	"bufio"
	"container/heap"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

// Classic libpcap file magics (as read little-endian from the first 4 bytes).
const (
	magicMicro     = 0xa1b2c3d4
	magicNano      = 0xa1b23c4d
	magicMicroSwap = 0xd4c3b2a1
	magicNanoSwap  = 0x4d3cb2a1
	magicPcapNG    = 0x0a0d0d0a // section header block type

	// MaxPacketLen bounds a single record (corrupt headers must not cause
	// huge allocations). tcpdump's default snaplen is 262144.
	MaxPacketLen = 262144

	// LinkTypeEthernet is DLT_EN10MB.
	LinkTypeEthernet = 1
)

var (
	// ErrPcapNG is returned for pcapng input; only classic pcap is supported
	// (tcpdump -w always writes classic pcap).
	ErrPcapNG = errors.New("pcapng format is not supported (expected classic pcap as written by tcpdump -w)")
	// ErrBadMagic is returned for files that are not pcap at all.
	ErrBadMagic = errors.New("not a pcap file (bad magic)")
	// ErrTruncated reports a partially written trailing record.
	ErrTruncated = errors.New("truncated pcap record")
	// ErrCorrupt reports an impossible record header.
	ErrCorrupt = errors.New("corrupt pcap record")
)

// Packet is one captured record.
type Packet struct {
	TS      time.Time
	OrigLen uint32
	Data    []byte
}

// Reader reads classic pcap files in any of the four variants
// (microsecond/nanosecond resolution × little/big endian).
type Reader struct {
	r        *bufio.Reader
	order    binary.ByteOrder
	nano     bool
	LinkType uint32
	Snaplen  uint32
	hdr      [16]byte
}

// NewReader parses the global header. An empty input returns io.EOF.
func NewReader(r io.Reader) (*Reader, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	var gh [24]byte
	n, err := io.ReadFull(br, gh[:])
	if err != nil {
		if n == 0 {
			return nil, io.EOF
		}
		if n >= 4 && binary.LittleEndian.Uint32(gh[:4]) == magicPcapNG {
			return nil, ErrPcapNG
		}
		return nil, fmt.Errorf("pcap global header: %w", ErrTruncated)
	}
	rd := &Reader{r: br}
	switch binary.LittleEndian.Uint32(gh[:4]) {
	case magicMicro:
		rd.order = binary.LittleEndian
	case magicNano:
		rd.order, rd.nano = binary.LittleEndian, true
	case magicMicroSwap:
		rd.order = binary.BigEndian
	case magicNanoSwap:
		rd.order, rd.nano = binary.BigEndian, true
	case magicPcapNG:
		return nil, ErrPcapNG
	default:
		return nil, ErrBadMagic
	}
	rd.Snaplen = rd.order.Uint32(gh[16:20])
	rd.LinkType = rd.order.Uint32(gh[20:24])
	return rd, nil
}

// Nano reports whether timestamps have nanosecond resolution.
func (r *Reader) Nano() bool { return r.nano }

// Next returns the next packet, io.EOF at a clean end, or ErrTruncated if
// the file ends inside a record (e.g. tcpdump was killed mid-write).
func (r *Reader) Next() (Packet, error) {
	n, err := io.ReadFull(r.r, r.hdr[:])
	if err != nil {
		if n == 0 && errors.Is(err, io.EOF) {
			return Packet{}, io.EOF
		}
		return Packet{}, ErrTruncated
	}
	sec := r.order.Uint32(r.hdr[0:4])
	frac := r.order.Uint32(r.hdr[4:8])
	incl := r.order.Uint32(r.hdr[8:12])
	orig := r.order.Uint32(r.hdr[12:16])
	if incl > MaxPacketLen {
		return Packet{}, fmt.Errorf("%w: record length %d exceeds %d", ErrCorrupt, incl, MaxPacketLen)
	}
	data := make([]byte, incl)
	if _, err := io.ReadFull(r.r, data); err != nil {
		return Packet{}, ErrTruncated
	}
	ns := int64(frac)
	if !r.nano {
		ns *= 1000
	}
	return Packet{TS: time.Unix(int64(sec), ns).UTC(), OrigLen: orig, Data: data}, nil
}

// Writer writes a classic pcap file with nanosecond timestamps
// (little-endian, magic 0xa1b23c4d), readable by Wireshark/tcpdump.
type Writer struct {
	w   io.Writer
	hdr [16]byte
}

// NewWriter writes the global header.
func NewWriter(w io.Writer, linkType, snaplen uint32) (*Writer, error) {
	var gh [24]byte
	binary.LittleEndian.PutUint32(gh[0:4], magicNano)
	binary.LittleEndian.PutUint16(gh[4:6], 2)
	binary.LittleEndian.PutUint16(gh[6:8], 4)
	binary.LittleEndian.PutUint32(gh[16:20], snaplen)
	binary.LittleEndian.PutUint32(gh[20:24], linkType)
	if _, err := w.Write(gh[:]); err != nil {
		return nil, err
	}
	return &Writer{w: w}, nil
}

// Write appends one packet.
func (w *Writer) Write(p Packet) error {
	if len(p.Data) > MaxPacketLen {
		return fmt.Errorf("%w: packet length %d exceeds %d", ErrCorrupt, len(p.Data), MaxPacketLen)
	}
	ts := p.TS.UnixNano()
	binary.LittleEndian.PutUint32(w.hdr[0:4], uint32(ts/1e9))
	binary.LittleEndian.PutUint32(w.hdr[4:8], uint32(ts%1e9))
	binary.LittleEndian.PutUint32(w.hdr[8:12], uint32(len(p.Data)))
	orig := p.OrigLen
	if orig < uint32(len(p.Data)) {
		orig = uint32(len(p.Data))
	}
	binary.LittleEndian.PutUint32(w.hdr[12:16], orig)
	if _, err := w.w.Write(w.hdr[:]); err != nil {
		return err
	}
	_, err := w.w.Write(p.Data)
	return err
}

// MergeStats summarizes a Merge.
type MergeStats struct {
	Files     int       `json:"files"`     // inputs that contained a pcap header
	Packets   int       `json:"packets"`   // packets written
	Dropped   int       `json:"dropped"`   // packets older than the cutoff
	Truncated int       `json:"truncated"` // inputs ending in a partial record
	First     time.Time `json:"first,omitzero"`
	Last      time.Time `json:"last,omitzero"`
}

type mergeItem struct {
	rd  *Reader
	pkt Packet
	idx int
}

type mergeHeap []*mergeItem

func (h mergeHeap) Len() int { return len(h) }
func (h mergeHeap) Less(i, j int) bool {
	if !h[i].pkt.TS.Equal(h[j].pkt.TS) {
		return h[i].pkt.TS.Before(h[j].pkt.TS)
	}
	return h[i].idx < h[j].idx
}
func (h mergeHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *mergeHeap) Push(x any)   { *h = append(*h, x.(*mergeItem)) }
func (h *mergeHeap) Pop() any {
	old := *h
	it := old[len(old)-1]
	*h = old[:len(old)-1]
	return it
}

// Merge stream-merges classic pcap inputs into dst ordered by packet
// timestamp, regardless of input order (tcpdump ring files wrap, so file
// names say nothing about age). Packets with a timestamp before cutoff are
// dropped (zero cutoff keeps everything). Memory is bounded: one buffered
// reader and one pending packet per input. Empty inputs are skipped; an
// input ending in a partial record is counted in Truncated and treated as
// ended. All inputs must share a link type.
func Merge(dst io.Writer, srcs []io.Reader, cutoff time.Time) (MergeStats, error) {
	var st MergeStats
	h := &mergeHeap{}
	var linkType, snaplen uint32
	haveLink := false
	for i, s := range srcs {
		rd, err := NewReader(s)
		if errors.Is(err, io.EOF) {
			continue
		}
		if err != nil {
			if errors.Is(err, ErrTruncated) {
				st.Truncated++
				continue
			}
			return st, fmt.Errorf("input %d: %w", i, err)
		}
		st.Files++
		if !haveLink {
			linkType, haveLink = rd.LinkType, true
		} else if rd.LinkType != linkType {
			return st, fmt.Errorf("input %d: link type %d differs from %d", i, rd.LinkType, linkType)
		}
		if rd.Snaplen > snaplen {
			snaplen = rd.Snaplen
		}
		if err := pushNext(h, &mergeItem{rd: rd, idx: i}, &st); err != nil {
			return st, fmt.Errorf("input %d: %w", i, err)
		}
	}
	if !haveLink {
		linkType = LinkTypeEthernet
	}
	if snaplen == 0 {
		snaplen = MaxPacketLen
	}
	w, err := NewWriter(dst, linkType, snaplen)
	if err != nil {
		return st, err
	}
	heap.Init(h)
	for h.Len() > 0 {
		it := (*h)[0]
		if !cutoff.IsZero() && it.pkt.TS.Before(cutoff) {
			st.Dropped++
		} else {
			if err := w.Write(it.pkt); err != nil {
				return st, err
			}
			if st.Packets == 0 {
				st.First = it.pkt.TS
			}
			st.Last = it.pkt.TS
			st.Packets++
		}
		p, err := it.rd.Next()
		switch {
		case err == nil:
			it.pkt = p
			heap.Fix(h, 0)
		case errors.Is(err, io.EOF):
			heap.Pop(h)
		case errors.Is(err, ErrTruncated):
			st.Truncated++
			heap.Pop(h)
		default:
			return st, fmt.Errorf("input %d: %w", it.idx, err)
		}
	}
	return st, nil
}

// pushNext reads the first packet of an input and adds it to the heap.
func pushNext(h *mergeHeap, it *mergeItem, st *MergeStats) error {
	p, err := it.rd.Next()
	switch {
	case err == nil:
		it.pkt = p
		*h = append(*h, it)
		return nil
	case errors.Is(err, io.EOF):
		return nil
	case errors.Is(err, ErrTruncated):
		st.Truncated++
		return nil
	}
	return err
}
