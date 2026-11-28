package pcapconv

import (
	"errors"
	"time"
)

// meta is what a header line says about the following packet.
type meta struct {
	ts    time.Time
	hasTS bool
	iface string
	dir   Direction
}

// maxRowWidth bounds the bytes a single hex row may carry.
const maxRowWidth = 64

// maxRowText bounds a hex row's text including wrapped continuations.
const maxRowText = 1024

// assembler turns header lines and hex rows into packets. It is shared by
// all parsers. Rows are decoded one row late: the next row's offset says how
// many bytes the previous row holds, and the IP/ARP header bounds the last.
type assembler struct {
	w  Writer
	o  Options
	st *Stats
	lr *lineReader // optional; supplies trailing-whitespace info for wraps

	pend     meta // header seen, waiting for rows
	havePend bool

	inPkt    bool
	m        meta
	data     []byte
	bad      SkipReason
	rowOff   int
	rowText  []byte
	rowTrail bool // rowText's source line ended in whitespace
	orphan   bool

	rowWidth int
	seq      int64
	scratch  []byte
	pkt      Packet
}

func newAssembler(w Writer, o Options, st *Stats) *assembler {
	return &assembler{w: w, o: o.withDefaults(), st: st}
}

// header registers a header line. A previous header that never received
// rows is counted as SkipNoData.
func (a *assembler) header(m meta) error {
	if err := a.finalize(); err != nil {
		return err
	}
	if a.havePend {
		a.st.skip(SkipNoData)
	}
	a.pend, a.havePend = m, true
	a.orphan = false
	return nil
}

// replaceHeader replaces the pending header (after re-joining a wrapped
// header line).
func (a *assembler) replaceHeader(m meta) {
	if a.havePend {
		a.pend = m
	}
}

// setTime sets the timestamp of the pending header (creating one).
func (a *assembler) setTime(t time.Time) {
	if !a.havePend {
		a.pend, a.havePend = meta{}, true
	}
	a.pend.ts, a.pend.hasTS = t, true
}

// row adds a hex row at offset off with the text after the offset.
func (a *assembler) row(off int, text string) error {
	if off == 0 {
		if err := a.finalize(); err != nil {
			return err
		}
		a.inPkt, a.orphan = true, false
		a.m = a.pend
		if !a.havePend {
			a.m = meta{}
		}
		a.havePend = false
		a.data = a.data[:0]
		a.bad = ""
		a.rowOff = 0
		a.rowText = append(a.rowText[:0], text...)
		a.rowTrail = a.lineTrail()
		return nil
	}
	if !a.inPkt {
		if !a.orphan {
			a.orphan = true
			a.havePend = false
			a.st.skip(SkipMissingStart)
		}
		return nil
	}
	if a.bad != "" {
		return nil
	}
	want := off - a.rowOff
	if want <= 0 || want > maxRowWidth {
		a.bad = SkipOffsetGap
		return nil
	}
	var got int
	a.data, got, _ = decodeRow(a.data, string(a.rowText), want, want)
	if got != want {
		a.bad = SkipOffsetGap
		return nil
	}
	if a.rowWidth == 0 {
		a.rowWidth = want
	}
	if len(a.data) > a.o.MaxPacket {
		a.bad = SkipTooLarge
		return nil
	}
	a.rowOff = off
	a.rowText = append(a.rowText[:0], text...)
	a.rowTrail = a.lineTrail()
	return nil
}

func (a *assembler) lineTrail() bool { return a.lr != nil && a.lr.trail }

// joinWrapped appends a terminal-width continuation to dst. A hard wrap
// splits a line at an arbitrary column, so the pieces are concatenated
// directly, re-inserting the whitespace cleanLine trimmed at the wrap point.
func joinWrapped(dst []byte, trail bool, text string) []byte {
	if trail {
		dst = append(dst, ' ')
	}
	return append(dst, text...)
}

func (a *assembler) width() int {
	if a.rowWidth > 0 {
		return a.rowWidth
	}
	return 16
}

// cont offers a line without an offset as a wrapped continuation of the
// current row. It is accepted only if that row looks cut short (fewer bytes
// than a full row and no ASCII column).
func (a *assembler) cont(text string) bool {
	if !a.inPkt || a.bad != "" || len(a.rowText)+len(text)+1 > maxRowText {
		return false
	}
	var got int
	var stop rowStop
	a.scratch, got, stop = decodeRow(a.scratch[:0], string(a.rowText), -1, a.width())
	if got >= a.width() || stop != stopEnd {
		return false
	}
	a.rowText = joinWrapped(a.rowText, a.rowTrail, text)
	a.rowTrail = a.lineTrail()
	return true
}

// finalize completes the current packet and writes or skips it.
func (a *assembler) finalize() error {
	if !a.inPkt {
		return nil
	}
	a.inPkt = false
	if a.bad != "" {
		a.st.skip(a.bad)
		return nil
	}
	lastStart := len(a.data)
	var stop rowStop
	a.data, _, stop = decodeRow(a.data, string(a.rowText), -1, a.width())
	if len(a.data) == 0 {
		a.st.skip(SkipEmpty)
		return nil
	}
	if len(a.data) > a.o.MaxPacket {
		a.st.skip(SkipTooLarge)
		return nil
	}
	lt := Classify(a.data)
	exp := ExpectedLen(a.data, lt)
	if exp > 0 && len(a.data) > exp && stop != stopSep {
		// Without an explicit ASCII separator the last row may have read
		// hex-looking ASCII; trust the header (keeping Ethernet padding).
		n := exp
		if lt == LinkTypeEthernet && n < minFrame {
			n = minFrame
		}
		if n < lastStart {
			n = lastStart
		}
		if n < len(a.data) {
			a.data = a.data[:n]
		}
	}
	orig := len(a.data)
	if exp > len(a.data) {
		if !a.o.KeepTruncated {
			a.st.skip(SkipTruncated)
			return nil
		}
		orig = exp
	}
	ts := a.m.ts
	if !a.m.hasTS {
		ts = a.o.BaseTime.Add(time.Duration(a.seq) * time.Microsecond)
	}
	a.seq++
	iface := a.m.iface
	if iface == "" {
		iface = a.o.DefaultInterface
	}
	a.pkt = Packet{Time: ts, Interface: iface, Direction: a.m.dir, LinkType: lt, Data: a.data, OrigLen: orig}
	err := a.w.WritePacket(&a.pkt)
	var se *SkipError
	switch {
	case errors.As(err, &se):
		a.st.skip(se.Reason)
		return nil
	case err != nil:
		return err
	}
	a.st.Packets++
	a.st.Bytes += int64(len(a.data))
	if orig > len(a.data) {
		a.st.Truncated++
	}
	a.st.noteInterface(iface)
	return nil
}

// conversionCounter is implemented by writers that convert link types.
type conversionCounter interface{ Conversions() int }

// finish completes parsing: the last packet, a dangling header and Flush.
func (a *assembler) finish(conv0 int) error {
	if err := a.finalize(); err != nil {
		return err
	}
	if a.havePend {
		a.havePend = false
		a.st.skip(SkipNoData)
	}
	if cc, ok := a.w.(conversionCounter); ok {
		a.st.Synthesized += cc.Conversions() - conv0
	}
	return a.w.Flush()
}

func conversions(w Writer) int {
	if cc, ok := w.(conversionCounter); ok {
		return cc.Conversions()
	}
	return 0
}
