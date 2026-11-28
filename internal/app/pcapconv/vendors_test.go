package pcapconv

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func parseWith(t *testing.T, p Parser, s string, o Options) (*memWriter, Stats) {
	t.Helper()
	w := &memWriter{}
	st, err := p.Parse(strings.NewReader(s), w, o)
	if err != nil {
		t.Fatal(err)
	}
	return w, st
}

func TestTcpdumpFormats(t *testing.T) {
	want := knownPackets()
	base := time.Date(2024, 5, 1, 0, 0, 0, 0, time.UTC)
	for _, ascii := range []bool{true, false} {
		in := "tcpdump: listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n" + renderTcpdump(want, ascii) + "7 packets captured\n"
		w, st := parseWith(t, Tcpdump{}, in, Options{BaseTime: base})
		if st.Skipped != 0 {
			t.Fatalf("ascii=%v skipped %v", ascii, st.SkipReasons)
		}
		wantPackets(t, w.pkts, want, true, false)
	}
}

func TestTcpdumpTimestampsAndInterfaces(t *testing.T) {
	row := "\t0x0000:  4500 001c 0000 0000 4001 0000 c000 0201  E...........\n\t0x0010:  c633 6402 0800 f7ff 0000 0000            .3d.........\n"
	pkt := ipv4(ipA, ipB, 1, icmpEcho(0))
	row = ""
	for off := 0; off < len(pkt); off += 16 {
		r := pkt[off:min(off+16, len(pkt))]
		row += "\t0x" + hexS([]byte{byte(off >> 8), byte(off)}) + ":  " + groups(r, 2, false, " ") + "\n"
	}
	loc := time.FixedZone("X", 3600)
	cases := []struct {
		name  string
		hdrs  []string
		o     Options
		times []time.Time
		iface string
		dir   Direction
	}{
		{"tttt", []string{"2024-05-01 10:00:00.000001 IP 192.0.2.1 > 198.51.100.2: ICMP echo request"}, Options{},
			[]time.Time{time.Date(2024, 5, 1, 10, 0, 0, 1000, time.UTC)}, "", DirUnknown},
		{"tt", []string{"1714557600.5 IP 192.0.2.1 > 198.51.100.2: ICMP"}, Options{},
			[]time.Time{time.Unix(1714557600, 5e8)}, "", DirUnknown},
		{"local-rollover", []string{"23:59:59.900000 IP x > y: ICMP", "00:00:00.100000 IP x > y: ICMP"},
			Options{Location: loc, BaseTime: time.Date(2024, 5, 1, 12, 0, 0, 0, loc)},
			[]time.Time{time.Date(2024, 5, 1, 23, 59, 59, 9e8, loc), time.Date(2024, 5, 2, 0, 0, 0, 1e8, loc)}, "", DirUnknown},
		{"any-in", []string{"10:00:00.000000 eth0  In  IP 192.0.2.1 > 198.51.100.2: ICMP"}, Options{},
			[]time.Time{time.Date(1970, 1, 1, 10, 0, 0, 0, time.UTC)}, "eth0", DirIn},
		{"any-out-no-ts", []string{"eth1 Out IP 192.0.2.1 > 198.51.100.2: ICMP"}, Options{},
			[]time.Time{time.Unix(0, 0)}, "eth1", DirOut},
		{"no-ts", []string{"IP 192.0.2.1 > 198.51.100.2: ICMP", "IP 192.0.2.1 > 198.51.100.2: ICMP"}, Options{},
			[]time.Time{time.Unix(0, 0), time.Unix(0, 1000)}, "", DirUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var sb strings.Builder
			for _, h := range c.hdrs {
				sb.WriteString(h + "\n" + row)
			}
			w, st := parseWith(t, Tcpdump{}, sb.String(), c.o)
			if len(w.pkts) != len(c.times) || st.Skipped != 0 {
				t.Fatalf("pkts %d stats %+v", len(w.pkts), st)
			}
			for i, p := range w.pkts {
				if !p.Time.Equal(c.times[i]) || p.Interface != c.iface || p.Direction != c.dir || !bytes.Equal(p.Data, pkt) {
					t.Errorf("pkt %d: %v %q %v", i, p.Time, p.Interface, p.Direction)
				}
			}
		})
	}
}

func TestParseClock(t *testing.T) {
	cases := []struct {
		in string
		ok bool
	}{{"10:00:00.5", true}, {"24:00:00.0", false}, {"10:60:00.0", false}, {"10:00:61.0", false}, {"1:00:00", false}, {"10-00-00.0", false}, {"10:00:xx", false}}
	for _, c := range cases {
		if _, ok := parseClock(c.in); ok != c.ok {
			t.Errorf("%q: %v", c.in, ok)
		}
	}
	c := &tdClock{o: &Options{Location: time.UTC}}
	if _, ok := c.parse([]string{"", "", "", ""}); ok {
		t.Error("empty match")
	}
	if _, ok := c.parse([]string{"", "", "99:00:00.0", ""}); ok {
		t.Error("bad clock")
	}
}

func TestTcpdumpWrappedRow(t *testing.T) {
	pkt := ipv4(ipA, ipB, 1, icmpEcho(20))
	in := renderTcpdump([]testPkt{{t0, "", 0, pkt}}, false)
	var sb strings.Builder
	for _, l := range strings.Split(strings.TrimSuffix(in, "\n"), "\n") {
		for len(l) > 30 {
			sb.WriteString(l[:30] + "\n")
			l = l[30:]
		}
		sb.WriteString(l + "\n")
	}
	w, st := parseWith(t, Tcpdump{}, sb.String(), Options{BaseTime: t0})
	if st.Skipped != 0 || len(w.pkts) != 1 || !bytes.Equal(w.pkts[0].Data, pkt) {
		t.Fatalf("%+v %x", st, w.pkts)
	}
}

func TestCiscoFormats(t *testing.T) {
	want := knownPackets()
	w, st := parseWith(t, CiscoIOSXE{}, renderCiscoWords(want), Options{})
	if st.Skipped != 0 {
		t.Fatalf("words skipped %v", st.SkipReasons)
	}
	wantPackets(t, w.pkts, want, false, false)

	w, st = parseWith(t, CiscoIOSXE{}, renderCiscoBytes(want), Options{BaseTime: t0})
	if st.Skipped != 0 {
		t.Fatalf("bytes skipped %v", st.SkipReasons)
	}
	wantPackets(t, w.pkts, want, true, false)
}

func TestCiscoArrivalTime(t *testing.T) {
	pkt := ipv4(ipA, ipB, 1, icmpEcho(4))
	body := ""
	for off := 0; off < len(pkt); off += 16 {
		r := pkt[off:min(off+16, len(pkt))]
		body += "  " + strings.ToUpper(hexS([]byte{byte(off >> 8), byte(off)})) + ":  " + groups(r, 4, true, " ") + "\n"
	}
	loc := time.FixedZone("CET", 3600)
	cases := []struct {
		line string
		want time.Time
	}{
		{"  Arrival Time: May  1, 2024 10:00:00.123456000 UTC", t0},
		{"  Arrival Time: May  1, 2024 11:00:00.123456000 CET", t0},
		{"  Arrival Time: May 1, 2024 11:00:00.123456", t0},
		{"  Arrival Time: Foo 1, 2024 11:00:00.123456", time.Unix(0, 0)},
	}
	for _, c := range cases {
		in := " 0\n Frame 1: 32 bytes on wire\n" + c.line + "\n" + body
		w, _ := parseWith(t, CiscoIOSXE{}, in, Options{Location: loc})
		if len(w.pkts) != 1 || !w.pkts[0].Time.Equal(c.want) {
			t.Errorf("%q: %+v", c.line, w.pkts)
		}
	}
	// Arrival time without index line creates a header.
	w, _ := parseWith(t, CiscoIOSXE{}, cases[0].line+"\n"+body, Options{})
	if len(w.pkts) != 1 || !w.pkts[0].Time.Equal(t0) {
		t.Errorf("no index: %+v", w.pkts)
	}
}

func TestParserErrorsAllVendors(t *testing.T) {
	in := map[Parser]string{
		FortiGate{}:  renderFG(knownPackets()[:1], fgStyle{ts: 'a', hex: true}),
		Tcpdump{}:    renderTcpdump(knownPackets()[:1], true),
		CiscoIOSXE{}: renderCiscoWords(knownPackets()[:1]) + " 1\n",
	}
	for p, s := range in {
		if _, err := p.Parse(errReader{}, &memWriter{}, Options{}); err != errBoom {
			t.Errorf("%s read: %v", p.ID(), err)
		}
		if _, err := p.Parse(strings.NewReader(s), &memWriter{err: errBoom}, Options{}); err != errBoom {
			t.Errorf("%s write: %v", p.ID(), err)
		}
		if p.Vendor() == "" {
			t.Error("vendor")
		}
	}
	// header-triggered finalize with a failing writer
	for p, s := range map[Parser]string{
		FortiGate{}:  renderFG(knownPackets()[:2], fgStyle{ts: 'a', hex: true}),
		Tcpdump{}:    renderTcpdump(knownPackets()[:2], true),
		CiscoIOSXE{}: renderCiscoBytes(knownPackets()[:2]),
	} {
		w := &memWriter{err: errBoom}
		if _, err := p.Parse(strings.NewReader(s), w, Options{}); err != errBoom {
			t.Errorf("%s: %v", p.ID(), err)
		}
	}
}

// fixtures maps testdata files to the parser that must detect them.
var fixtures = map[string]string{
	"fortigate_v6_any.txt":  "fortigate.sniffer",
	"cisco_iosxe_dump.txt":  "cisco.iosxe.epc",
	"tcpdump_XX_tttt.txt":   "tcpdump.hex",
	"fortigate_v4_hdrs.txt": "fortigate.sniffer",
	"tshark_x.txt":          "cisco.iosxe.epc",
	"tshark_Px.txt":         "cisco.iosxe.epc",
}

func TestDetectFixtures(t *testing.T) {
	for f, id := range fixtures {
		b, err := os.ReadFile("testdata/" + f)
		if err != nil {
			t.Fatal(err)
		}
		p, score, err := Default.Detect(b)
		if err != nil || p.ID() != id {
			t.Errorf("%s: detected %v (%.2f) err %v, want %s", f, p, score, err, id)
		}
	}
	gen := map[string]string{
		renderFG(knownPackets(), fgStyle{ts: 'a', iface: true, hex: true}): "fortigate.sniffer",
		renderFG(knownPackets(), fgStyle{ts: 'r', hex: true}):              "fortigate.sniffer",
		noisy(renderFG(knownPackets(), fgStyle{ts: 'a', hex: true}), 0):    "fortigate.sniffer",
		renderTcpdump(knownPackets(), true):                                "tcpdump.hex",
		renderTcpdump(knownPackets(), false):                               "tcpdump.hex",
		renderCiscoWords(knownPackets()):                                   "cisco.iosxe.epc",
		renderCiscoBytes(knownPackets()):                                   "cisco.iosxe.epc",
	}
	for s, id := range gen {
		p, _, err := Default.Detect([]byte(s))
		if err != nil || p.ID() != id {
			t.Errorf("generated %s: got %v %v", id, p, err)
		}
	}
	if _, _, err := Default.Detect([]byte("hello world\nnothing here\n")); !errors.Is(err, ErrNoParser) {
		t.Errorf("want ErrNoParser, got %v", err)
	}
	if clamp01(-1) != 0 || clamp01(2) != 1 {
		t.Error("clamp")
	}
}

func TestFixtureFortiGateV6(t *testing.T) {
	f, err := os.Open("testdata/fortigate_v6_any.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := &memWriter{}
	st, err := FortiGate{}.Parse(f, w, Options{})
	if err != nil {
		t.Fatal(err)
	}
	req := unhexS("02005e00000b02005e00000a0800 45000024abcd40004001a2b9c000020ac633641408005435123400016162636465666768 00000000000000000000")
	rep := unhexS("45000024567840003f01f90ec6336414c000020a00005c35123400016162636465666768")
	if st.Skipped != 0 || len(w.pkts) != 2 {
		t.Fatalf("%+v", st)
	}
	exp := []struct {
		data  []byte
		lt    LinkType
		iface string
		dir   Direction
		ts    time.Time
	}{
		{req, LinkTypeEthernet, "port1", DirIn, t0},
		{rep, LinkTypeRaw, "ssl.root", DirOut, time.Date(2024, 5, 1, 10, 0, 0, 124001000, time.UTC)},
	}
	for i, e := range exp {
		p := w.pkts[i]
		if !bytes.Equal(p.Data, e.data) || p.LinkType != e.lt || p.Interface != e.iface || p.Direction != e.dir || !p.Time.Equal(e.ts) {
			t.Errorf("pkt %d: %+v", i, p)
		}
	}
}

func TestFixtureOthers(t *testing.T) {
	cases := []struct {
		file    string
		parser  Parser
		packets int
		skipped int
	}{
		{"cisco_iosxe_dump.txt", CiscoIOSXE{}, 2, 0},
		{"tcpdump_XX_tttt.txt", Tcpdump{}, 2, 0},
		{"fortigate_v4_hdrs.txt", FortiGate{}, 0, 3},
		{"tshark_x.txt", CiscoIOSXE{}, 2, 0},
		{"tshark_Px.txt", CiscoIOSXE{}, 2, 0},
	}
	rep := unhexS("45000024567840003f01f90ec6336414c000020a00005c35123400016162636465666768")
	for _, c := range cases {
		b, err := os.ReadFile("testdata/" + c.file)
		if err != nil {
			t.Fatal(err)
		}
		w, st := parseWith(t, c.parser, string(b), Options{})
		if len(w.pkts) != c.packets || st.Skipped != c.skipped {
			t.Fatalf("%s: %d packets, stats %+v", c.file, len(w.pkts), st)
		}
		if c.packets > 0 && !bytes.Contains(w.pkts[1].Data, rep) {
			t.Errorf("%s: reply %x", c.file, w.pkts[1].Data)
		}
		if c.file == "tshark_Px.txt" && !w.pkts[1].Time.Equal(time.Unix(0, 545000)) {
			t.Errorf("tshark -P relative time %v", w.pkts[1].Time)
		}
	}
}

// genReader streams a large FortiGate capture without holding it in memory.
type genReader struct {
	chunk []byte
	left  int
	pos   int
}

func (g *genReader) Read(p []byte) (int, error) {
	if g.left == 0 {
		return 0, io.EOF
	}
	n := copy(p, g.chunk[g.pos:])
	g.pos += n
	if g.pos == len(g.chunk) {
		g.pos = 0
		g.left--
	}
	return n, nil
}

type countWriter struct{ n int64 }

func (c *countWriter) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }

func TestLargeStreamBounded(t *testing.T) {
	chunk := []byte(noisy(renderFG(knownPackets(), fgStyle{ts: 'a', iface: true, hex: true}), 0))
	reps := (8 << 20) / len(chunk)
	if testing.Short() {
		reps = 50
	}
	var out countWriter
	st, p, err := Convert(&genReader{chunk: chunk, left: reps}, &out, Config{Format: FormatPCAPNG})
	if err != nil {
		t.Fatal(err)
	}
	if p.ID() != "fortigate.sniffer" || st.Packets != reps*len(knownPackets()) || st.Skipped != 0 {
		t.Fatalf("packets %d want %d, stats %+v", st.Packets, reps*len(knownPackets()), st)
	}
	if out.n < st.Bytes {
		t.Fatal("output smaller than packet bytes")
	}
}
