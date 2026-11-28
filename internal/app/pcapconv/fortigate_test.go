package pcapconv

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

func parseFGString(t *testing.T, s string, o Options) (*memWriter, Stats) {
	t.Helper()
	w := &memWriter{}
	st, err := FortiGate{}.Parse(strings.NewReader(s), w, o)
	if err != nil {
		t.Fatal(err)
	}
	if w.flushes != 1 {
		t.Fatalf("flushes = %d", w.flushes)
	}
	return w, st
}

func TestFortiGateVerbosity6Absolute(t *testing.T) {
	want := knownPackets()
	w, st := parseFGString(t, renderFG(want, fgStyle{ts: 'a', iface: true, hex: true}), Options{})
	wantPackets(t, w.pkts, want, true, true)
	if st.Skipped != 0 || st.Packets != len(want) {
		t.Fatalf("stats %+v", st)
	}
	wantLT := []LinkType{LinkTypeRaw, LinkTypeEthernet, LinkTypeEthernet, LinkTypeRaw, LinkTypeEthernet, LinkTypeEthernet, LinkTypeRaw}
	for i, p := range w.pkts {
		if p.LinkType != wantLT[i] {
			t.Errorf("packet %d linktype %v want %v", i, p.LinkType, wantLT[i])
		}
	}
	if strings.Join(st.Interfaces, ",") != "port1,port2,ssl.root,internal1,port3" {
		t.Errorf("interfaces %v", st.Interfaces)
	}
}

func TestFortiGateTimestampFormats(t *testing.T) {
	loc := time.FixedZone("CEST", 2*3600)
	want := knownPackets()
	cases := []struct {
		name  string
		style fgStyle
		o     Options
		check bool
	}{
		{"local", fgStyle{ts: 'l', loc: loc, iface: true, hex: true}, Options{Location: loc}, true},
		{"relative", fgStyle{ts: 'r', iface: true, hex: true}, Options{BaseTime: t0}, true},
		{"relative-crlf", fgStyle{ts: 'r', iface: true, hex: true, crlf: true}, Options{BaseTime: t0}, true},
		{"none-v3", fgStyle{hex: true}, Options{}, false},
		{"absolute-spaces", fgStyle{ts: 'a', iface: true, hex: true, spaces: true}, Options{}, true},
		{"relative-spaces-v3", fgStyle{ts: 'r', hex: true, spaces: true}, Options{BaseTime: t0}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w, st := parseFGString(t, renderFG(want, c.style), c.o)
			wantPackets(t, w.pkts, want, c.check, c.style.iface)
			if p, _, err := Default.Detect([]byte(renderFG(want, c.style))); err != nil || p.ID() != "fortigate.sniffer" {
				t.Errorf("detect: %v %v", p, err)
			}
			if st.Skipped != 0 {
				t.Fatalf("skipped %v", st.SkipReasons)
			}
			if !c.check {
				// synthesized: epoch + n µs
				for i, p := range w.pkts {
					if !p.Time.Equal(time.Unix(0, int64(i)*1000)) {
						t.Errorf("packet %d time %v", i, p.Time)
					}
				}
			}
		})
	}
}

func TestFortiGateHeaderOnly(t *testing.T) {
	w, st := parseFGString(t, renderFG(knownPackets(), fgStyle{ts: 'a', iface: true}), Options{})
	if len(w.pkts) != 0 || st.SkipReasons[SkipNoData] != len(knownPackets()) {
		t.Fatalf("pkts %d stats %+v", len(w.pkts), st)
	}
}

// noisy injects console noise: ANSI colors, pager prompts, prompts, banner
// and trailer lines, CRLF and terminal-width wraps.
func noisy(s string, width int) string {
	var sb strings.Builder
	sb.WriteString("\x1b[0mFGT-EXAMPLE # diagnose sniffer packet any 'host 192.0.2.1' 6 0 a\r\n")
	sb.WriteString("interfaces=[any]\r\nfilters=[host 192.0.2.1]\r\n")
	for i, l := range strings.Split(strings.TrimSuffix(s, "\n"), "\n") {
		if i%7 == 3 {
			sb.WriteString("--More--\r        \r")
		}
		color := i%11 == 5
		for width > 0 && len(l) > width {
			piece := l[:width]
			if color { // escape sequences take no columns
				piece = "\x1b[32m" + piece + "\x1b[0m"
			}
			sb.WriteString(piece + "\r\n")
			l = l[width:]
		}
		if color {
			l = "\x1b[1;31m" + l + "\x1b[0m"
		}
		sb.WriteString(l + "\r\n")
	}
	sb.WriteString("\r\n42 packets received by filter\r\n0 packets dropped by kernel\r\nFGT-EXAMPLE # ")
	return sb.String()
}

func TestFortiGateNoiseAndWraps(t *testing.T) {
	want := knownPackets()
	for _, width := range []int{0, 80, 37, 23, 17, 13} {
		w, st := parseFGString(t, noisy(renderFG(want, fgStyle{ts: 'a', iface: true, hex: true}), width), Options{})
		if st.Skipped != 0 {
			t.Fatalf("width %d: skipped %v", width, st.SkipReasons)
		}
		wantPackets(t, w.pkts, want, true, true)
	}
}

func TestFortiGatePreambleInterface(t *testing.T) {
	s := "interfaces=[port9]\nfilters=[]\n" + renderFG(knownPackets()[:1], fgStyle{ts: 'a', hex: true})
	w, _ := parseFGString(t, s, Options{})
	if len(w.pkts) != 1 || w.pkts[0].Interface != "port9" {
		t.Fatalf("%+v", w.pkts)
	}
	w, _ = parseFGString(t, s, Options{DefaultInterface: "x"})
	if w.pkts[0].Interface != "x" {
		t.Fatalf("explicit default interface overridden: %q", w.pkts[0].Interface)
	}
}

func TestFortiGateDefects(t *testing.T) {
	p := knownPackets()[0]
	full := renderFG([]testPkt{p}, fgStyle{ts: 'a', iface: true, hex: true})
	lines := strings.Split(full, "\n")
	// lines[0] header, [1..] rows, then "", "".
	cases := []struct {
		name   string
		in     string
		o      Options
		reason SkipReason
		pkts   int
	}{
		{"truncated-eof", strings.Join(lines[:3], "\n"), Options{}, SkipTruncated, 0},
		{"offset-gap", strings.Join(append(lines[:2:2], lines[3:]...), "\n"), Options{}, SkipOffsetGap, 0},
		{"missing-start", strings.Join(append(lines[:1:1], lines[2:]...), "\n"), Options{}, SkipMissingStart, 0},
		{"too-large", full, Options{MaxPacket: 20}, SkipTooLarge, 0},
		{"backwards", lines[0] + "\n" + lines[1] + "\n" + lines[2] + "\n" + strings.Replace(lines[2], "0x0010", "0x0008", 1) + "\n", Options{}, SkipOffsetGap, 0},
		{"empty", lines[0] + "\n0x0000\t\t....\n", Options{}, SkipEmpty, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w, st := parseFGString(t, c.in, c.o)
			if len(w.pkts) != c.pkts || st.SkipReasons[c.reason] != 1 || st.Skipped != 1 {
				t.Fatalf("pkts=%d stats=%+v", len(w.pkts), st)
			}
		})
	}
	t.Run("keep-truncated", func(t *testing.T) {
		w, st := parseFGString(t, strings.Join(lines[:3], "\n"), Options{KeepTruncated: true})
		if len(w.pkts) != 1 || st.Truncated != 1 || w.pkts[0].OrigLen != len(p.data) || len(w.pkts[0].Data) != 32 {
			t.Fatalf("pkts=%+v stats=%+v", w.pkts, st)
		}
	})
}

func TestFortiGateSpacesSingleSpaceASCII(t *testing.T) {
	// A 6-byte last row expands to exactly one space before the ASCII
	// column; the header's total length must bound the packet.
	pkt := ipv4(ipA, ipB, 6, tcpSeg(1, 2, []byte("ab")))[:38]
	pkt[3] = 38
	pkt[10], pkt[11] = 0, 0
	ck := Checksum(pkt[:20])
	pkt[10], pkt[11] = byte(ck>>8), byte(ck)
	in := renderFG([]testPkt{{t0, "port1", DirIn, pkt}}, fgStyle{ts: 'a', iface: true, hex: true, spaces: true})
	if !strings.Contains(in, "0x0020   "+groups(pkt[32:], 2, false, " ")+" ") {
		t.Fatalf("fixture does not have a single-space ASCII column:\n%s", in)
	}
	w, st := parseFGString(t, in, Options{})
	if st.Skipped != 0 || len(w.pkts) != 1 || !bytes.Equal(w.pkts[0].Data, pkt) {
		t.Fatalf("%+v %x", st, w.pkts)
	}
}

func TestFortiGateAmbiguousLastRow(t *testing.T) {
	// Last row "6465 6164" followed by single-space ASCII "dead": the IP
	// total length bounds the packet.
	pkt := ipv4(ipA, ipB, 17, []byte{0, 1, 0, 2, 0, 16, 0, 0, 1, 2, 3, 4, 'd', 'e', 'a', 'd'})
	var rows []string
	for off := 0; off < len(pkt); off += 16 {
		row := pkt[off:min(off+16, len(pkt))]
		rows = append(rows, fmt.Sprintf("0x%04x %s %s", off, groups(row, 2, false, " "), asciiCol(row)))
	}
	in := "0.000001 192.0.2.1.1 -> 198.51.100.2.2: udp 4\n" + strings.Join(rows, "\n") + "\n"
	w, st := parseFGString(t, in, Options{})
	if st.Skipped != 0 || len(w.pkts) != 1 || !bytes.Equal(w.pkts[0].Data, pkt) {
		t.Fatalf("stats %+v pkts %x\nwant %x", st, w.pkts, pkt)
	}
}

func TestFortiGateWriterErrors(t *testing.T) {
	in := renderFG(knownPackets()[:2], fgStyle{ts: 'a', iface: true, hex: true})
	w := &memWriter{skipAll: SkipUnconvertible}
	st, err := FortiGate{}.Parse(strings.NewReader(in), w, Options{})
	if err != nil || st.SkipReasons[SkipUnconvertible] != 2 {
		t.Fatalf("err %v stats %+v", err, st)
	}
	w = &memWriter{err: errBoom}
	if _, err := (FortiGate{}).Parse(strings.NewReader(in), w, Options{}); err != errBoom {
		t.Fatalf("err %v", err)
	}
	if _, err := (FortiGate{}).Parse(errReader{}, &memWriter{}, Options{}); err != errBoom {
		t.Fatalf("read err %v", err)
	}
}

func TestParseFGHeader(t *testing.T) {
	o := Options{Location: time.UTC, BaseTime: t0}
	cases := []struct {
		in    string
		ok    bool
		iface string
		dir   Direction
		ts    time.Time
	}{
		{"2024-05-01 10:00:00.123456 port1 in 192.0.2.1.443 -> 198.51.100.2.51514: psh 12345 ack 678", true, "port1", DirIn, t0},
		{"2024-05-01 10:00:00 wan1 out 192.0.2.1 -> 198.51.100.2: icmp: echo request", true, "wan1", DirOut, t0.Truncate(time.Second)},
		{"1.000000 port2 -- arp who-has 192.0.2.1 tell 198.51.100.2", true, "port2", DirUnknown, t0.Add(time.Second)},
		{"192.0.2.1.443 -> 198.51.100.2.51514: psh 12345 ack 678", true, "", DirUnknown, time.Time{}},
		{"arp who-has 192.0.2.1 tell 198.51.100.2", true, "", DirUnknown, time.Time{}},
		{"port1 in 192.0.2.1 -> 198.51.100.2: icmp", true, "port1", DirIn, time.Time{}},
		{"FGT-EXAMPLE # diagnose sniffer packet any", false, "", 0, time.Time{}},
		{"random console text", false, "", 0, time.Time{}},
		{"2024-13-45 99:00:00.1 x", false, "", 0, time.Time{}},
	}
	for _, c := range cases {
		m, ok := parseFGHeader(c.in, &o)
		if ok != c.ok || m.iface != c.iface || m.dir != c.dir || !m.ts.Equal(c.ts) {
			t.Errorf("%q: got %+v %v", c.in, m, ok)
		}
	}
}

func TestParseSeconds(t *testing.T) {
	cases := []struct {
		in string
		d  time.Duration
		ok bool
	}{
		{"0.918957", 918957 * time.Microsecond, true},
		{"12.5", 12500 * time.Millisecond, true},
		{"3", 3 * time.Second, true},
		{"1.1234567891", 1123456789, true},
		{"x.1", 0, false},
		{"1.x", 0, false},
		{"99999999999.0", 0, false},
	}
	for _, c := range cases {
		d, ok := parseSeconds(c.in)
		if d != c.d || ok != c.ok {
			t.Errorf("%q: %v %v", c.in, d, ok)
		}
	}
}
