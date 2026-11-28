package pcapconv

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestChecksum(t *testing.T) {
	h := ipv4(ipA, ipB, 6, nil)
	if Checksum(h) != 0 {
		t.Fatal("valid header must sum to 0")
	}
	if Checksum([]byte{0x01}) != ^uint16(0x0100) {
		t.Fatal("odd length")
	}
}

func TestClassify(t *testing.T) {
	sll := append(unhexS("0000 0001 0006 02005e00000a0000 0800"), ipv4(ipA, ipB, 1, nil)...)
	badCk := ipv4(ipA, ipB, 1, nil)
	badCk[10] ^= 0xff
	cases := []struct {
		name string
		b    []byte
		want LinkType
	}{
		{"ipv4", ipv4(ipA, ipB, 1, nil), LinkTypeRaw},
		{"ipv4-bad-checksum", badCk, LinkTypeRaw},
		{"ipv6", ipv6UDP(ip6A, ip6B, nil), LinkTypeRaw},
		{"eth-ipv4", eth(macA, macB, etherIPv4, ipv4(ipA, ipB, 1, nil)), LinkTypeEthernet},
		{"eth-ipv6", eth(macA, macB, etherIPv6, ipv6UDP(ip6A, ip6B, nil)), LinkTypeEthernet},
		{"eth-mac-starts-4", eth(macMulti4, macB, etherIPv4, ipv4(ipA, ipB, 1, nil)), LinkTypeEthernet},
		{"eth-mac-starts-6", eth([]byte{0x66, 1, 2, 3, 4, 5}, macB, etherIPv6, ipv6UDP(ip6A, ip6B, nil)), LinkTypeEthernet},
		{"vlan", vlan(macA, macB, 5, etherIPv4, ipv4(ipA, ipB, 1, nil)), LinkTypeEthernet},
		{"arp", arpReq(), LinkTypeEthernet},
		{"sll", sll, LinkTypeLinuxSLL},
		{"junk", []byte{0xff, 0xee}, LinkTypeEthernet},
		{"empty", nil, LinkTypeEthernet},
	}
	for _, c := range cases {
		if got := Classify(c.b); got != c.want {
			t.Errorf("%s: %v want %v", c.name, got, c.want)
		}
	}
}

func unhexS(s string) []byte {
	var b []byte
	s = strings.Join(strings.Fields(s), "")
	for i := 0; i+1 < len(s); i += 2 {
		hi, _ := hexVal(s[i])
		lo, _ := hexVal(s[i+1])
		b = append(b, hi<<4|lo)
	}
	return b
}

func TestExpectedLen(t *testing.T) {
	v4 := ipv4(ipA, ipB, 1, icmpEcho(10))
	v6 := ipv6UDP(ip6A, ip6B, []byte("abc"))
	sll := append(unhexS("0000 0001 0006 02005e00000a0000 0800"), v4...)
	tso := append([]byte{}, v4...)
	tso[2], tso[3] = 0, 0
	jumbo := append([]byte{}, v6...)
	jumbo[4], jumbo[5] = 0, 0
	cases := []struct {
		name string
		b    []byte
		lt   LinkType
		want int
	}{
		{"raw4", v4, LinkTypeRaw, len(v4)},
		{"raw6", v6, LinkTypeRaw, len(v6)},
		{"eth4", eth(macA, macB, etherIPv4, v4), LinkTypeEthernet, 14 + len(v4)},
		{"vlan", vlan(macA, macB, 1, etherIPv4, v4), LinkTypeEthernet, 18 + len(v4)},
		{"arp", arpReq(), LinkTypeEthernet, 42},
		{"sll", sll, LinkTypeLinuxSLL, 16 + len(v4)},
		{"tso", tso, LinkTypeRaw, -1},
		{"jumbo", jumbo, LinkTypeRaw, -1},
		{"short-eth", []byte{1, 2}, LinkTypeEthernet, -1},
		{"short-sll", []byte{1, 2}, LinkTypeLinuxSLL, -1},
		{"short-ip4", []byte{0x45, 0}, LinkTypeRaw, -1},
		{"short-ip6", []byte{0x60, 0}, LinkTypeRaw, -1},
		{"short-arp", eth(macA, macB, etherARP, nil)[:16], LinkTypeEthernet, -1},
		{"empty-raw", nil, LinkTypeRaw, -1},
		{"bad-nibble", []byte{0x10}, LinkTypeRaw, -1},
		{"other-etype", eth(macA, macB, etherLLDP, nil), LinkTypeEthernet, -1},
		{"vlan-short", append(eth(macA, macB, etherVLAN, nil)[:14], 0), LinkTypeEthernet, -1},
		{"unknown-lt", v4, 7, -1},
	}
	for _, c := range cases {
		if got := ExpectedLen(c.b, c.lt); got != c.want {
			t.Errorf("%s: %d want %d", c.name, got, c.want)
		}
	}
}

func TestConvertLinkEdgeCases(t *testing.T) {
	v4 := ipv4(ipA, ipB, 1, nil)
	sll := append(unhexS("0000 0001 0006 02005e00000a0000 0800"), v4...)
	sllARP := append(unhexS("0000 0001 0006 02005e00000a0000 0806"), 1, 2)
	cases := []struct {
		name string
		p    Packet
		to   LinkType
		ok   bool
		pre  string
	}{
		{"same", Packet{LinkType: LinkTypeRaw, Data: v4}, LinkTypeRaw, true, "45"},
		{"raw-bad-nibble", Packet{LinkType: LinkTypeRaw, Data: []byte{0x10}}, LinkTypeEthernet, false, ""},
		{"raw-to-unknown", Packet{LinkType: LinkTypeRaw, Data: v4}, 7, false, ""},
		{"eth-short", Packet{LinkType: LinkTypeEthernet, Data: []byte{1}}, LinkTypeRaw, false, ""},
		{"sll-to-raw", Packet{LinkType: LinkTypeLinuxSLL, Data: sll}, LinkTypeRaw, true, "45"},
		{"sll-arp-to-raw", Packet{LinkType: LinkTypeLinuxSLL, Data: sllARP}, LinkTypeRaw, false, ""},
		{"sll-to-eth", Packet{LinkType: LinkTypeLinuxSLL, Data: sll}, LinkTypeEthernet, true, "02000000000202005e00000a0800"},
		{"sll-short", Packet{LinkType: LinkTypeLinuxSLL, Data: []byte{1}}, LinkTypeRaw, false, ""},
		{"unknown-from", Packet{LinkType: 7, Data: v4}, LinkTypeRaw, false, ""},
	}
	for _, c := range cases {
		out, ok := ConvertLink(nil, &c.p, c.to)
		if ok != c.ok || !bytes.HasPrefix(out, unhexS(c.pre)) {
			t.Errorf("%s: ok=%v out=%x", c.name, ok, out)
		}
	}
}

func TestLinkTypeAndDirectionStrings(t *testing.T) {
	for _, c := range []struct {
		lt   LinkType
		name string
	}{{LinkTypeEthernet, "EN10MB"}, {LinkTypeRaw, "RAW"}, {LinkTypeLinuxSLL, "LINUX_SLL"}, {9, "LINKTYPE(9)"}} {
		if c.lt.String() != c.name {
			t.Errorf("%d: %s", c.lt, c.lt)
		}
	}
	for _, s := range []string{"en10mb", "raw", "sll", "linux_sll", "ethernet"} {
		if _, err := ParseLinkType(s); err != nil {
			t.Error(s, err)
		}
	}
	if _, err := ParseLinkType("fddi"); err == nil {
		t.Error("want error")
	}
	if DirIn.String() != "in" || DirOut.String() != "out" || DirUnknown.String() != "unknown" {
		t.Error("direction strings")
	}
	for _, s := range []string{"pcap", "pcapng", "pcap-ns"} {
		if _, err := ParseFormat(s); err != nil {
			t.Error(s, err)
		}
	}
	if _, err := ParseFormat("erf"); err == nil {
		t.Error("want error")
	}
}

func TestParseOffset(t *testing.T) {
	all := offset0x | offsetColon | offsetSpaces
	cases := []struct {
		in    string
		style offsetStyle
		off   int
		rest  string
		ok    bool
	}{
		{"0x0010\t 4500", offset0x, 16, "\t 4500", true},
		{"\t0x0020:  4500", offset0x, 32, "  4500", true},
		{"  0030:  0050568D", offsetColon, 48, "  0050568D", true},
		{"0040  00 50 56", offsetSpaces, 64, "  00 50 56", true},
		{" 0040  00 50", offsetSpaces, 0, "", false}, // indented: not tshark style
		{"0x0010\t 4500", offsetColon, 0, "", false}, // prefix not allowed
		{"0010: 45", offset0x, 0, "", false},         // colon style not allowed
		{"0x001", all, 0, "", false},                 // too short
		{"0x0010x", all, 0, "", false},               // junk after offset
		{"0x0010", all, 0, "", false},                // nothing after
		{"4500 0034 1c46", all, 0, "", false},        // continuation, not a row
		{"0x000123456\t", all, 0, "", false},         // 9 digits
		{"0x00ABCDEF: 45", offset0x, 0xabcdef, " 45", true},
	}
	for _, c := range cases {
		off, rest, ok := parseOffset(c.in, c.style)
		if off != c.off || rest != c.rest || ok != c.ok {
			t.Errorf("%q: %d %q %v", c.in, off, rest, ok)
		}
	}
}

func TestDecodeRow(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want int
		max  int
		out  string
		stop rowStop
	}{
		{"fortigate", "\t 4500 0034 1c46\tE..4.F", -1, 16, "450000341c46", stopSep},
		{"tcpdump-X", "  4500 0034  E..4", -1, 16, "45000034", stopSep},
		{"tcpdump-x", "  4500 0034", -1, 16, "45000034", stopEnd},
		{"cisco", "  0050568D 7A6A   .PV.zj", -1, 16, "0050568d7a6a", stopSep},
		{"tshark-gap", "  00 01 02 03 04 05 06 07  08 09   ..........", -1, 16, "00010203040506070809", stopSep},
		{"ascii-single-space", " 4500 0034 E..4", -1, 16, "45000034", stopToken},
		{"hexlike-ascii", " 6465 6164 dead", -1, 16, "64656164dead", stopEnd},
		{"wanted", " 4500 0034 dead", 4, 4, "45000034", stopWant},
		{"want-overrun", " 450000", 2, 2, "", stopToken},
		{"cap", " 0102 0304", -1, 2, "0102", stopWant},
		{"odd-at-end", " 4500 003", -1, 16, "4500", stopEnd},
		{"odd-mid", " 4500 003 x", -1, 16, "4500", stopToken},
		{"no-hex-tab", "\t\tE..", -1, 16, "", stopSep},
		{"trailing-space", " 4500 ", -1, 16, "4500", stopSep},
		{"empty", "", -1, 16, "", stopEnd},
		{"uppercase", " ABCD", -1, 16, "abcd", stopEnd},
	}
	for _, c := range cases {
		out, n, stop := decodeRow(nil, c.in, c.want, c.max)
		if hx := strings.ToLower(hexS(out)); hx != c.out || n != len(out) || stop != c.stop {
			t.Errorf("%s: %s n=%d stop=%d", c.name, hx, n, stop)
		}
	}
}

func hexS(b []byte) string {
	const d = "0123456789abcdef"
	var sb strings.Builder
	for _, c := range b {
		sb.WriteByte(d[c>>4])
		sb.WriteByte(d[c&15])
	}
	return sb.String()
}

func TestCleanLine(t *testing.T) {
	cases := []struct{ in, out string }{
		{"plain", "plain"},
		{"\x1b[1;32mgreen\x1b[0m", "green"},
		{"title\x1b]0;window\x07x", "titlex"},
		{"st\x1b]0;w\x1b\\x", "stx"},
		{"cs\x1b(Bx", "csx"},
		{"ab\bc", "ac"},
		{"\b\bx", "x"},
		{"--More-- x", "x"},
		{" --More-- ", ""},
		{"a\x00b\x7fc", "abc"},
		{"\xef\xbb\xbfbom", "bom"},
		{"tab\tkeep\t ", "tab\tkeep"},
		{"\x1b", ""},
		{"\x1b[", ""},
		{"\x1b]unterminated", ""},
		{"\x1b(", ""},
		{"\x1b=x", "x"},
	}
	for _, c := range cases {
		if got := cleanLine([]byte(c.in)); got != c.out {
			t.Errorf("%q: %q want %q", c.in, got, c.out)
		}
	}
	if _, tr := cleanLineTrail([]byte("ab ")); !tr {
		t.Error("trail")
	}
}

func TestIsNoise(t *testing.T) {
	noise := []string{"", "   ", "FGT-EXAMPLE # diagnose sniffer packet any", "FGT-EXAMPLE (root) # ", "Router#show monitor capture CAP buffer dump",
		"12 packets received by filter", "0 packets dropped by kernel", "tcpdump: verbose output suppressed",
		"listening on eth0, link-type EN10MB", "user@host:~$ x", "user@host$ ", "Router>", "Router>enable"}
	for _, s := range noise {
		if !isNoise(s) {
			t.Errorf("%q should be noise", s)
		}
	}
	data := []string{"0x0000\t 4500", "2024-05-01 10:00:00.123456 port1 in 192.0.2.1 -> 198.51.100.2: icmp",
		"10:00:00.000001 IP 192.0.2.1 > 198.51.100.2: ICMP", "192.0.2.1.443 -> 198.51.100.2.51514: psh", "  0", "port1 in 192.0.2.1 -> x", "02:00:5e:00:00:0a > 02:00:5e:00:00:0b, ethertype IPv4"}
	for _, s := range data {
		if isNoise(s) {
			t.Errorf("%q should not be noise", s)
		}
	}
}

func TestLineReader(t *testing.T) {
	long := strings.Repeat("x", MaxLine+10)
	in := "a\r\nb\rc\n" + long + "\nd \n\x1b[31me\x1b[0m"
	var st Stats
	lr := newLineReader(bufioSmall(in), &st)
	var got []string
	var trails []bool
	for {
		l, err := lr.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, l)
		trails = append(trails, lr.trail)
	}
	if strings.Join(got, "|") != "a||b|c|d|e" {
		t.Fatalf("lines %q", got)
	}
	if !trails[4] || trails[0] {
		t.Fatalf("trails %v", trails)
	}
	if st.LongLines != 1 || st.Lines != 4 {
		t.Fatalf("stats %+v", st)
	}
	// overlong final line without newline
	st = Stats{}
	lr = newLineReader(strings.NewReader("ok\n"+long), &st)
	lr.next()
	if _, err := lr.next(); err != io.EOF || st.LongLines != 1 {
		t.Fatalf("err %v %+v", err, st)
	}
	lr = newLineReader(errReader{}, &st)
	if _, err := lr.next(); err != errBoom {
		t.Fatal(err)
	}
	if n := len(sampleLines([]byte("a\nb\rc\nd"), 3)); n != 3 {
		t.Fatal(n)
	}
}

// bufioSmall returns a reader that yields data in tiny chunks.
func bufioSmall(s string) io.Reader { return &chunkReader{s: s, n: 7} }

type chunkReader struct {
	s string
	n int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if c.s == "" {
		return 0, io.EOF
	}
	n := min(c.n, len(p), len(c.s))
	copy(p, c.s[:n])
	c.s = c.s[n:]
	return n, nil
}

func TestStatsBounds(t *testing.T) {
	var st Stats
	for i := 0; i < MaxInterfaces+10; i++ {
		st.noteInterface(strings.Repeat("i", i+1))
	}
	st.noteInterface("")
	st.noteInterface("i")
	if len(st.Interfaces) != MaxInterfaces {
		t.Fatal(len(st.Interfaces))
	}
}

func TestAssemblerDirect(t *testing.T) {
	w := &memWriter{}
	var st Stats
	a := newAssembler(w, Options{}, &st)
	// setTime without a header creates one.
	a.setTime(t0)
	if err := a.row(0, " 4500 001c 0000 0000 4001 0000 c000 0201"); err != nil {
		t.Fatal(err)
	}
	a.replaceHeader(meta{}) // no pending header: no-op
	if a.cont("garbage") {
		t.Fatal("complete row must not take a continuation")
	}
	if err := a.finish(0); err != nil {
		t.Fatal(err)
	}
	if st.Skipped != 1 || st.SkipReasons[SkipTruncated] != 1 {
		t.Fatalf("%+v", st)
	}
	// row width larger than the max is an offset gap
	st = Stats{}
	a = newAssembler(w, Options{}, &st)
	a.row(0, " 45")
	a.row(maxRowWidth+1, " 45")
	a.row(maxRowWidth+17, " 45") // ignored after bad
	a.finish(0)
	if st.SkipReasons[SkipOffsetGap] != 1 {
		t.Fatalf("%+v", st)
	}
	if got := joinWrapped([]byte("ab"), true, "cd"); string(got) != "ab cd" {
		t.Fatal(string(got))
	}
}
