package pcapconv

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// Fake addresses only (RFC 5737, locally administered MACs).
var (
	ipA  = netip.MustParseAddr("192.0.2.1")
	ipB  = netip.MustParseAddr("198.51.100.2")
	ip6A = netip.MustParseAddr("2001:db8::1")
	ip6B = netip.MustParseAddr("2001:db8::2")
	macA = []byte{0x02, 0x00, 0x5e, 0x00, 0x00, 0x0a}
	macB = []byte{0x02, 0x00, 0x5e, 0x00, 0x00, 0x0b}
	// macMulti4 starts with nibble 4 so a naive first-nibble check would
	// mistake the frame for IPv4.
	macMulti4 = []byte{0x45, 0x00, 0x5e, 0x00, 0x00, 0x0c}
)

func ipv4(src, dst netip.Addr, proto byte, payload []byte) []byte {
	h := make([]byte, 20, 20+len(payload))
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(h[4:], 0x1c46)
	h[6] = 0x40
	h[8] = 64
	h[9] = proto
	s, d := src.As4(), dst.As4()
	copy(h[12:], s[:])
	copy(h[16:], d[:])
	binary.BigEndian.PutUint16(h[10:], Checksum(h))
	return append(h, payload...)
}

func tcpSeg(sport, dport uint16, payload []byte) []byte {
	t := make([]byte, 20, 20+len(payload))
	binary.BigEndian.PutUint16(t[0:], sport)
	binary.BigEndian.PutUint16(t[2:], dport)
	binary.BigEndian.PutUint32(t[4:], 12345)
	binary.BigEndian.PutUint32(t[8:], 678)
	t[12] = 5 << 4
	t[13] = 0x18
	binary.BigEndian.PutUint16(t[14:], 65535)
	return append(t, payload...)
}

func icmpEcho(n int) []byte {
	b := make([]byte, 8+n)
	b[0] = 8
	for i := 8; i < len(b); i++ {
		b[i] = byte(i)
	}
	binary.BigEndian.PutUint16(b[2:], Checksum(b))
	return b
}

func ipv6UDP(src, dst netip.Addr, payload []byte) []byte {
	h := make([]byte, 40)
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:], uint16(8+len(payload)))
	h[6] = 17
	h[7] = 64
	s, d := src.As16(), dst.As16()
	copy(h[8:], s[:])
	copy(h[24:], d[:])
	u := make([]byte, 8)
	binary.BigEndian.PutUint16(u[0:], 53)
	binary.BigEndian.PutUint16(u[2:], 5353)
	binary.BigEndian.PutUint16(u[4:], uint16(8+len(payload)))
	return append(append(h, u...), payload...)
}

func eth(dst, src []byte, etype uint16, payload []byte) []byte {
	b := append(append(append([]byte{}, dst...), src...), byte(etype>>8), byte(etype))
	b = append(b, payload...)
	for len(b) < minFrame {
		b = append(b, 0)
	}
	return b
}

func vlan(dst, src []byte, id uint16, etype uint16, payload []byte) []byte {
	b := append(append(append([]byte{}, dst...), src...), 0x81, 0x00, byte(id>>8), byte(id), byte(etype>>8), byte(etype))
	return append(b, payload...)
}

func arpReq() []byte {
	p := []byte{0, 1, 8, 0, 6, 4, 0, 1}
	p = append(p, macA...)
	a, b := ipA.As4(), ipB.As4()
	p = append(p, a[:]...)
	p = append(p, 0, 0, 0, 0, 0, 0)
	p = append(p, b[:]...)
	return eth([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, macA, etherARP, p)
}

// testPkt is a known packet plus what the console header says about it.
type testPkt struct {
	t     time.Time
	iface string
	dir   Direction
	data  []byte
}

var t0 = time.Date(2024, 5, 1, 10, 0, 0, 123456000, time.UTC)

func knownPackets() []testPkt {
	return []testPkt{
		{t0, "port1", DirIn, ipv4(ipA, ipB, 6, tcpSeg(443, 51514, []byte("hello, world 0123456789")))},
		{t0.Add(1500 * time.Microsecond), "port2", DirOut, eth(macA, macB, etherIPv4, ipv4(ipB, ipA, 1, icmpEcho(40)))},
		{t0.Add(2 * time.Millisecond), "port2", DirIn, arpReq()},
		{t0.Add(3 * time.Millisecond), "ssl.root", DirOut, ipv6UDP(ip6A, ip6B, []byte("dns-ish payload"))},
		{t0.Add(4 * time.Millisecond), "internal1", DirIn, vlan(macB, macA, 100, etherIPv4, ipv4(ipA, ipB, 1, icmpEcho(16)))},
		{t0.Add(5 * time.Millisecond), "port3", DirIn, eth(macMulti4, macA, etherIPv4, ipv4(ipA, ipB, 6, tcpSeg(22, 40000, nil)))},
		{t0.Add(6 * time.Millisecond), "port1", DirOut, ipv4(ipB, ipA, 6, tcpSeg(51514, 443, bytes.Repeat([]byte{0xde, 0xad}, 300)))},
	}
}

func asciiCol(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

// groups renders b as hex groups of n bytes separated by sep.
func groups(b []byte, n int, upper bool, sep string) string {
	var parts []string
	for i := 0; i < len(b); i += n {
		e := min(i+n, len(b))
		s := fmt.Sprintf("%x", b[i:e])
		if upper {
			s = strings.ToUpper(s)
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, sep)
}

// fgStyle controls FortiGate rendering.
type fgStyle struct {
	ts    byte // 'a', 'l', 'r', 0 = none
	loc   *time.Location
	iface bool // verbosity 4-6
	hex   bool
	crlf  bool
	// spaces expands tabs at 8-column stops, as a terminal copy does.
	spaces bool
}

func expandTabs(l string) string {
	var sb strings.Builder
	col := 0
	for i := 0; i < len(l); i++ {
		if l[i] == '\t' {
			n := 8 - col%8
			sb.WriteString(strings.Repeat(" ", n))
			col += n
			continue
		}
		sb.WriteByte(l[i])
		col++
	}
	return sb.String()
}

func renderFG(pkts []testPkt, s fgStyle) string {
	var sb strings.Builder
	nl := "\n"
	if s.crlf {
		nl = "\r\n"
	}
	for _, p := range pkts {
		switch s.ts {
		case 'a':
			sb.WriteString(p.t.UTC().Format("2006-01-02 15:04:05.000000") + " ")
		case 'l':
			sb.WriteString(p.t.In(s.loc).Format("2006-01-02 15:04:05.000000") + " ")
		case 'r':
			d := p.t.Sub(t0)
			fmt.Fprintf(&sb, "%d.%06d ", int(d/time.Second), int(d%time.Second/time.Microsecond))
		}
		if s.iface {
			dir := "in"
			if p.dir == DirOut {
				dir = "out"
			}
			sb.WriteString(p.iface + " " + dir + " ")
		}
		sb.WriteString("192.0.2.1.443 -> 198.51.100.2.51514: psh 12345 ack 678" + nl)
		if s.hex {
			for off := 0; off < len(p.data); off += 16 {
				row := p.data[off:min(off+16, len(p.data))]
				line := fmt.Sprintf("0x%04x\t %s\t%s", off, groups(row, 2, false, " "), asciiCol(row))
				if s.spaces {
					line = expandTabs(line)
				}
				sb.WriteString(line + nl)
			}
			sb.WriteString(nl)
		}
	}
	return sb.String()
}

func renderTcpdump(pkts []testPkt, ascii bool) string {
	var sb strings.Builder
	for _, p := range pkts {
		sb.WriteString(p.t.UTC().Format("15:04:05.000000") + " IP 192.0.2.1.443 > 198.51.100.2.51514: Flags [P.], length 1\n")
		for off := 0; off < len(p.data); off += 16 {
			row := p.data[off:min(off+16, len(p.data))]
			if ascii {
				fmt.Fprintf(&sb, "\t0x%04x:  %-39s  %s\n", off, groups(row, 2, false, " "), asciiCol(row))
			} else {
				fmt.Fprintf(&sb, "\t0x%04x:  %s\n", off, groups(row, 2, false, " "))
			}
		}
	}
	return sb.String()
}

func renderCiscoWords(pkts []testPkt) string {
	var sb strings.Builder
	sb.WriteString("Router#show monitor capture CAP buffer dump\n\n")
	for i, p := range pkts {
		fmt.Fprintf(&sb, " %d\n", i)
		for off := 0; off < len(p.data); off += 16 {
			row := p.data[off:min(off+16, len(p.data))]
			fmt.Fprintf(&sb, "  %04X:  %-35s   %s\n", off, groups(row, 4, true, " "), asciiCol(row))
		}
		sb.WriteString("\n")
	}
	sb.WriteString("Router#\n")
	return sb.String()
}

func renderCiscoBytes(pkts []testPkt) string {
	var sb strings.Builder
	for i, p := range pkts {
		d := p.t.Sub(t0)
		fmt.Fprintf(&sb, "  %d   %d.%06d 192.0.2.1 -> 198.51.100.2 ICMP 98 Echo (ping) request\n\n", i+1, int(d/time.Second), int(d%time.Second/time.Microsecond))
		for off := 0; off < len(p.data); off += 16 {
			row := p.data[off:min(off+16, len(p.data))]
			h := groups(row[:min(8, len(row))], 1, false, " ")
			if len(row) > 8 {
				h += "  " + groups(row[8:], 1, false, " ")
			}
			fmt.Fprintf(&sb, "%04x  %-48s   %s\n", off, h, asciiCol(row))
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

// memWriter collects packets.
type memWriter struct {
	pkts    []Packet
	flushes int
	skipAll SkipReason
	err     error
}

func (m *memWriter) WritePacket(p *Packet) error {
	if m.err != nil {
		return m.err
	}
	if m.skipAll != "" {
		return &SkipError{Reason: m.skipAll}
	}
	c := *p
	c.Data = append([]byte(nil), p.Data...)
	m.pkts = append(m.pkts, c)
	return nil
}

func (m *memWriter) Flush() error { m.flushes++; return m.err }

// wantPackets compares collected packets with known ones.
func wantPackets(t *testing.T, got []Packet, want []testPkt, checkTime, checkIface bool) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d packets, want %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i].Data, want[i].data) {
			t.Errorf("packet %d data mismatch:\n got %x\nwant %x", i, got[i].Data, want[i].data)
		}
		if checkTime && !got[i].Time.Equal(want[i].t) {
			t.Errorf("packet %d time %v want %v", i, got[i].Time, want[i].t)
		}
		if checkIface && (got[i].Interface != want[i].iface || got[i].Direction != want[i].dir) {
			t.Errorf("packet %d iface %q/%v want %q/%v", i, got[i].Interface, got[i].Direction, want[i].iface, want[i].dir)
		}
	}
}

var errBoom = errors.New("boom")

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errBoom }
