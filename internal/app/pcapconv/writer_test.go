package pcapconv

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPCAPWriterLiteral(t *testing.T) {
	var buf bytes.Buffer
	w, err := NewPCAPWriter(&buf, LinkTypeEthernet, false, 65535)
	if err != nil {
		t.Fatal(err)
	}
	frame := eth(macA, macB, etherIPv4, ipv4(ipA, ipB, 1, icmpEcho(0)))[:16]
	if err := w.WritePacket(&Packet{Time: time.Unix(1, 2999), LinkType: LinkTypeEthernet, Data: frame, OrigLen: 60}); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	want := unhex(t, `d4c3b2a1 0200 0400 00000000 00000000 ffff0000 01000000
		01000000 02000000 10000000 3c000000`)
	want = append(want, frame...)
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("got  %x\nwant %x", buf.Bytes(), want)
	}
	if w.LinkType() != LinkTypeEthernet || w.Conversions() != 0 {
		t.Fatal("accessors")
	}
}

func TestPCAPWriterNanoAndConversion(t *testing.T) {
	cases := []struct {
		lt      LinkType
		in      Packet
		wantHdr string // expected link header prefix (hex)
		skip    bool
	}{
		{LinkTypeEthernet, Packet{LinkType: LinkTypeRaw, Direction: DirIn, Data: ipv4(ipA, ipB, 1, nil)}, "02000000000202000000000108 00", false},
		{LinkTypeEthernet, Packet{LinkType: LinkTypeRaw, Direction: DirOut, Data: ipv6UDP(ip6A, ip6B, nil)}, "02000000000102000000000286dd", false},
		{LinkTypeRaw, Packet{LinkType: LinkTypeEthernet, Data: eth(macA, macB, etherIPv4, ipv4(ipA, ipB, 1, nil))}, "4500", false},
		{LinkTypeRaw, Packet{LinkType: LinkTypeEthernet, Data: vlan(macA, macB, 7, etherIPv4, ipv4(ipA, ipB, 1, nil))}, "4500", false},
		{LinkTypeRaw, Packet{LinkType: LinkTypeEthernet, Data: arpReq()}, "", true},
		{LinkTypeLinuxSLL, Packet{LinkType: LinkTypeRaw, Direction: DirOut, Data: ipv4(ipA, ipB, 1, nil)}, "0004 fffe 0000 0000000000000000 0800 45", false},
		{LinkTypeLinuxSLL, Packet{LinkType: LinkTypeEthernet, Direction: DirIn, Data: eth(macA, macB, etherIPv4, ipv4(ipA, ipB, 1, nil))}, "0000 0001 0006 02005e00000b0000 0800 45", false},
	}
	for i, c := range cases {
		var buf bytes.Buffer
		w, err := NewPCAPWriter(&buf, c.lt, true, 0)
		if err != nil {
			t.Fatal(err)
		}
		c.in.Time = time.Unix(5, 123456789)
		err = w.WritePacket(&c.in)
		var se *SkipError
		if c.skip {
			if !errors.As(err, &se) || se.Reason != SkipUnconvertible || se.Error() == "" {
				t.Fatalf("%d: want skip, got %v", i, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		w.Flush()
		rd, err := NewReader(&buf)
		if err != nil {
			t.Fatal(err)
		}
		if !rd.Nanosecond() || rd.LinkType() != c.lt || rd.IsPCAPNG() {
			t.Fatalf("%d: header", i)
		}
		p, err := rd.Next()
		if err != nil {
			t.Fatal(err)
		}
		if !p.Time.Equal(time.Unix(5, 123456789)) {
			t.Errorf("%d: time %v", i, p.Time)
		}
		want := unhex(t, c.wantHdr)
		if !bytes.HasPrefix(p.Data, want) {
			t.Errorf("%d: data %x want prefix %x", i, p.Data, want)
		}
		if p.OrigLen != len(p.Data) || w.Conversions() != 1 {
			t.Errorf("%d: orig %d len %d conv %d", i, p.OrigLen, len(p.Data), w.Conversions())
		}
	}
}

func TestPCAPWriterErrors(t *testing.T) {
	if _, err := NewPCAPWriter(io.Discard, 99, false, 0); err == nil {
		t.Fatal("want unsupported link type error")
	}
	w, err := NewPCAPWriter(failWriter{}, LinkTypeRaw, false, 10)
	if err != nil {
		t.Fatal(err) // buffered
	}
	big := Packet{LinkType: LinkTypeRaw, Data: make([]byte, 100<<10)}
	if err := w.WritePacket(&big); err == nil {
		// snaplen 10 truncates, so the bufio buffer is not exceeded
		if err := w.Flush(); err == nil {
			t.Fatal("want write error")
		}
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errBoom }

func TestPCAPNGLiteral(t *testing.T) {
	var buf bytes.Buffer
	w := NewPCAPNGWriter(&buf, PCAPNGOptions{Nanosecond: true, Snaplen: 65535, UserAppl: "x"})
	if err := w.WritePacket(&Packet{Time: time.Unix(1, 0), Interface: "p1", LinkType: LinkTypeEthernet, Direction: DirIn, Data: []byte{0xaa}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	want := unhex(t, `
		0a0d0d0a 28000000 4d3c2b1a 0100 0000 ffffffffffffffff 0400 0100 78000000 00000000 28000000
		01000000 28000000 0100 0000 ffff0000 0200 0200 70310000 0900 0100 09000000 00000000 28000000
		06000000 30000000 00000000 00000000 00ca9a3b 01000000 01000000 aa000000 0200 0400 01000000 00000000 30000000`)
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("got  %x\nwant %x", buf.Bytes(), want)
	}
}

func TestPCAPNGInterfacesAndRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	w := NewPCAPNGWriter(&buf, PCAPNGOptions{})
	pk := knownPackets()
	for _, p := range pk {
		if err := w.WritePacket(&Packet{Time: p.t, Interface: p.iface, Direction: p.dir, LinkType: Classify(p.data), Data: p.data}); err != nil {
			t.Fatal(err)
		}
	}
	// Same name, different link type => separate IDB; unknown direction => no flags.
	if err := w.WritePacket(&Packet{Time: t0, Interface: "port1", LinkType: LinkTypeEthernet, Data: arpReq(), OrigLen: 100}); err != nil {
		t.Fatal(err)
	}
	w.Flush()
	rd, err := NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if !rd.IsPCAPNG() {
		t.Fatal("not pcapng")
	}
	var got []Packet
	for {
		p, err := rd.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, *p)
	}
	wantPackets(t, got[:len(pk)], pk, true, true)
	last := got[len(got)-1]
	if last.Interface != "port1" || last.LinkType != LinkTypeEthernet || last.Direction != DirUnknown || last.OrigLen != 100 {
		t.Fatalf("last %+v", last)
	}
	ifs := rd.Interfaces()
	if len(ifs) != 6 || ifs[5].Interface != "port1" || ifs[0].LinkType != LinkTypeRaw {
		t.Fatalf("interfaces %+v", ifs)
	}
}

func TestPCAPNGLimitsAndErrors(t *testing.T) {
	var buf bytes.Buffer
	w := NewPCAPNGWriter(&buf, PCAPNGOptions{Snaplen: 4})
	for i := 0; i < MaxInterfaces; i++ {
		if err := w.WritePacket(&Packet{Interface: string(rune('a'+i%26)) + strings.Repeat("x", i/26), LinkType: LinkTypeRaw, Data: []byte{0x45, 1, 2, 3, 4, 5}}); err != nil {
			t.Fatal(err)
		}
	}
	err := w.WritePacket(&Packet{Interface: "overflow", LinkType: LinkTypeRaw, Data: []byte{0x45}})
	var se *SkipError
	if !errors.As(err, &se) || se.Reason != SkipTooManyIfaces {
		t.Fatalf("want too many ifaces, got %v", err)
	}
	w.Flush()
	rd, _ := NewReader(&buf)
	p, err := rd.Next()
	if err != nil || len(p.Data) != 4 || p.OrigLen != 6 {
		t.Fatalf("snaplen: %v %+v", err, p)
	}
	// Empty capture: Flush still writes a valid section header.
	buf.Reset()
	NewPCAPNGWriter(&buf, PCAPNGOptions{}).Flush()
	rd, err = NewReader(&buf)
	if err != nil || !rd.IsPCAPNG() {
		t.Fatal(err)
	}
	if _, err := rd.Next(); err != io.EOF {
		t.Fatalf("empty: %v", err)
	}
	// Write errors are sticky.
	fw := NewPCAPNGWriter(failWriter{}, PCAPNGOptions{})
	big := Packet{LinkType: LinkTypeRaw, Data: make([]byte, 128<<10)}
	if err := fw.WritePacket(&big); err == nil {
		t.Fatal("want error")
	}
	if err := fw.WritePacket(&big); err == nil {
		t.Fatal("want sticky error")
	}
	if err := fw.Flush(); err == nil {
		t.Fatal("want flush error")
	}
}

func TestReaderErrors(t *testing.T) {
	var ok bytes.Buffer
	w, _ := NewPCAPWriter(&ok, LinkTypeRaw, false, 0)
	w.WritePacket(&Packet{LinkType: LinkTypeRaw, Data: []byte{0x45, 0, 0, 1}})
	w.Flush()
	good := ok.Bytes()

	be := make([]byte, 24)
	binary.BigEndian.PutUint32(be, pcapMagicNano)
	binary.BigEndian.PutUint32(be[20:], 101)
	be = append(be, 0, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0, 1, 0, 0, 0, 1, 0x45)
	rd, err := NewReader(bytes.NewReader(be))
	if err != nil {
		t.Fatal(err)
	}
	p, err := rd.Next()
	if err != nil || !p.Time.Equal(time.Unix(1, 5)) || rd.LinkType() != LinkTypeRaw {
		t.Fatalf("big-endian: %v %+v", err, p)
	}
	beMicro := append([]byte{}, be...)
	binary.BigEndian.PutUint32(beMicro, pcapMagicMicro)
	if rd, err := NewReader(bytes.NewReader(beMicro)); err != nil || rd.Nanosecond() {
		t.Fatal("be micro", err)
	}

	var ng bytes.Buffer
	nw := NewPCAPNGWriter(&ng, PCAPNGOptions{})
	nw.WritePacket(&Packet{LinkType: LinkTypeRaw, Data: []byte{0x45, 0, 0, 1}, Direction: DirOut})
	nw.Flush()
	ngb := ng.Bytes()
	shbLen := int(binary.LittleEndian.Uint32(ngb[4:]))

	cases := map[string][]byte{
		"empty":         nil,
		"bad magic":     []byte("not a pcap file at all, really"),
		"short header":  good[:10],
		"short record":  good[:24+16+1],
		"short rec hdr": good[:24+5],
		"huge record":   append(append([]byte{}, good[:24]...), 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0x7f, 0, 0, 0, 0),
		"ng short":      ngb[:len(ngb)-3],
		"ng bad bom":    append(append(append([]byte{}, ngb[:8]...), 1, 2, 3, 4), ngb[12:]...),
		"ng bad length": append(append(append([]byte{}, ngb[:4]...), 5, 0, 0, 0), ngb[8:]...),
		"ng trailer":    append(append([]byte{}, ngb[:len(ngb)-4]...), 0, 0, 0, 0),
		"ng short hdr":  ngb[:4+2],
		"ng epb no idb": append(append([]byte{}, ngb[:shbLen]...), ngb[len(ngb)-48:]...),
		"ng shb trunc":  ngb[:8],
	}
	for name, b := range cases {
		rd, err := NewReader(bytes.NewReader(b))
		if err != nil {
			continue
		}
		for i := 0; i < 10 && err == nil; i++ {
			_, err = rd.Next()
		}
		if err == nil || err == io.EOF {
			t.Errorf("%s: want error, got %v", name, err)
		}
	}
	if tsUnit(6) != 1e6 || tsUnit(9) != 1e9 || tsUnit(0x80|10) != 1024 {
		t.Fatal("tsUnit")
	}
}
