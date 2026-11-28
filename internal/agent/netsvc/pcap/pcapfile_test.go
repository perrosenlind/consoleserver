package pcap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"
)

type tpkt struct {
	ts   time.Time
	data string
}

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func at(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }

// buildPcap writes a classic pcap in the requested variant.
func buildPcap(order binary.ByteOrder, nano bool, linkType uint32, pkts ...tpkt) []byte {
	var b bytes.Buffer
	magic := uint32(magicMicro)
	if nano {
		magic = magicNano
	}
	hdr := make([]byte, 24)
	order.PutUint32(hdr[0:], magic)
	order.PutUint16(hdr[4:], 2)
	order.PutUint16(hdr[6:], 4)
	order.PutUint32(hdr[16:], 65535)
	order.PutUint32(hdr[20:], linkType)
	b.Write(hdr)
	for _, p := range pkts {
		rh := make([]byte, 16)
		order.PutUint32(rh[0:], uint32(p.ts.Unix()))
		frac := uint32(p.ts.Nanosecond())
		if !nano {
			frac /= 1000
		}
		order.PutUint32(rh[4:], frac)
		order.PutUint32(rh[8:], uint32(len(p.data)))
		order.PutUint32(rh[12:], uint32(len(p.data)+10))
		b.Write(rh)
		b.WriteString(p.data)
	}
	return b.Bytes()
}

func readAll(t *testing.T, b []byte) (*Reader, []Packet) {
	t.Helper()
	rd, err := NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	var out []Packet
	for {
		p, err := rd.Next()
		if errors.Is(err, io.EOF) {
			return rd, out
		}
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		out = append(out, p)
	}
}

func TestReaderMagics(t *testing.T) {
	ts := t0.Add(123456789 * time.Nanosecond)
	cases := []struct {
		name  string
		order binary.ByteOrder
		nano  bool
		want  time.Time
	}{
		{"usec-le", binary.LittleEndian, false, t0.Add(123456 * time.Microsecond)},
		{"nsec-le", binary.LittleEndian, true, ts},
		{"usec-be", binary.BigEndian, false, t0.Add(123456 * time.Microsecond)},
		{"nsec-be", binary.BigEndian, true, ts},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rd, pk := readAll(t, buildPcap(tc.order, tc.nano, 113, tpkt{ts, "abc"}, tpkt{ts.Add(time.Second), "de"}))
			if rd.LinkType != 113 || rd.Snaplen != 65535 || rd.Nano() != tc.nano {
				t.Fatalf("header: %+v nano=%v", rd, rd.Nano())
			}
			if len(pk) != 2 || !pk[0].TS.Equal(tc.want) || string(pk[0].Data) != "abc" || pk[0].OrigLen != 13 {
				t.Fatalf("packets: %+v", pk)
			}
		})
	}
}

func TestReaderErrors(t *testing.T) {
	good := buildPcap(binary.LittleEndian, false, 1, tpkt{t0, "abcdef"})
	ng := make([]byte, 28)
	binary.LittleEndian.PutUint32(ng, magicPcapNG)
	corrupt := buildPcap(binary.LittleEndian, false, 1)
	rh := make([]byte, 16)
	binary.LittleEndian.PutUint32(rh[8:], MaxPacketLen+1)
	corrupt = append(corrupt, rh...)
	cases := []struct {
		name    string
		in      []byte
		hdrErr  error
		nextErr error
	}{
		{"empty", nil, io.EOF, nil},
		{"pcapng", ng, ErrPcapNG, nil},
		{"pcapng-short", ng[:8], ErrPcapNG, nil},
		{"bad-magic", make([]byte, 24), ErrBadMagic, nil},
		{"short-header", good[:10], ErrTruncated, nil},
		{"truncated-record-header", good[:30], nil, ErrTruncated},
		{"truncated-data", good[:len(good)-2], nil, ErrTruncated},
		{"corrupt-length", corrupt, nil, ErrCorrupt},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rd, err := NewReader(bytes.NewReader(tc.in))
			if tc.hdrErr != nil {
				if !errors.Is(err, tc.hdrErr) {
					t.Fatalf("header err = %v, want %v", err, tc.hdrErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			_, err = rd.Next()
			if !errors.Is(err, tc.nextErr) {
				t.Fatalf("next err = %v, want %v", err, tc.nextErr)
			}
		})
	}
}

type failWriter struct{ after int }

func (f *failWriter) Write(p []byte) (int, error) {
	if f.after <= 0 {
		return 0, errors.New("disk full")
	}
	f.after--
	return len(p), nil
}

func TestWriter(t *testing.T) {
	var b bytes.Buffer
	w, err := NewWriter(&b, 1, 100)
	if err != nil {
		t.Fatal(err)
	}
	ts := t0.Add(987654321 * time.Nanosecond)
	if err := w.Write(Packet{TS: ts, OrigLen: 2, Data: []byte("hello")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(Packet{Data: make([]byte, MaxPacketLen+1)}); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("oversize: %v", err)
	}
	rd, pk := readAll(t, b.Bytes())
	if !rd.Nano() || rd.LinkType != 1 || rd.Snaplen != 100 {
		t.Fatalf("header %+v", rd)
	}
	if len(pk) != 1 || !pk[0].TS.Equal(ts) || pk[0].OrigLen != 5 {
		t.Fatalf("got %+v", pk)
	}
	if _, err := NewWriter(&failWriter{}, 1, 1); err == nil {
		t.Fatal("expected header write error")
	}
	w2, _ := NewWriter(&failWriter{after: 1}, 1, 1)
	if err := w2.Write(Packet{TS: ts, Data: []byte("x")}); err == nil {
		t.Fatal("expected record write error")
	}
}

func mergeOut(t *testing.T, srcs [][]byte, cutoff time.Time) (MergeStats, []Packet, error) {
	t.Helper()
	var rs []io.Reader
	for _, s := range srcs {
		rs = append(rs, bytes.NewReader(s))
	}
	var out bytes.Buffer
	st, err := Merge(&out, rs, cutoff)
	if err != nil {
		return st, nil, err
	}
	_, pk := readAll(t, out.Bytes())
	return st, pk, nil
}

func names(pk []Packet) string {
	var s string
	for _, p := range pk {
		s += string(p.Data)
	}
	return s
}

func TestMerge(t *testing.T) {
	le, be := binary.LittleEndian, binary.BigEndian
	// Ring wrapped: file "0" holds the newest packets, file "1" the oldest.
	f0 := buildPcap(le, false, 1, tpkt{at(500), "E"}, tpkt{at(600), "F"})
	f1 := buildPcap(be, true, 1, tpkt{at(100), "A"}, tpkt{at(200), "B"})
	f2 := buildPcap(le, true, 1, tpkt{at(300), "C"}, tpkt{at(400), "D"})
	trunc := buildPcap(le, false, 1, tpkt{at(450), "X"}, tpkt{at(700), "Y"})
	trunc = trunc[:len(trunc)-1]
	ng := make([]byte, 24)
	binary.LittleEndian.PutUint32(ng, magicPcapNG)
	other := buildPcap(le, false, 105, tpkt{at(1), "Z"})
	corrupt := buildPcap(le, false, 1, tpkt{at(1), "Q"})
	rh := make([]byte, 16)
	binary.LittleEndian.PutUint32(rh[8:], MaxPacketLen+5)
	corrupt = append(corrupt, rh...)
	tie1 := buildPcap(le, false, 1, tpkt{at(100), "1"})
	tie2 := buildPcap(le, false, 1, tpkt{at(100), "2"})

	cases := []struct {
		name      string
		srcs      [][]byte
		cutoff    time.Time
		want      string
		dropped   int
		truncated int
		files     int
		wantErr   bool
	}{
		{"wrapped-order", [][]byte{f0, f1, f2}, time.Time{}, "ABCDEF", 0, 0, 3, false},
		{"cutoff", [][]byte{f0, f1, f2}, at(250), "CDEF", 2, 0, 3, false},
		{"cutoff-inclusive", [][]byte{f1}, at(200), "B", 1, 0, 1, false},
		{"empty-input-skipped", [][]byte{nil, f1}, time.Time{}, "AB", 0, 0, 1, false},
		{"truncated-tail", [][]byte{trunc, f1}, time.Time{}, "ABX", 0, 1, 2, false},
		{"truncated-header", [][]byte{f1[:10], f1}, time.Time{}, "AB", 0, 1, 1, false},
		{"truncated-first-record", [][]byte{f1[:30], f0}, time.Time{}, "EF", 0, 1, 2, false},
		{"tie-break-input-order", [][]byte{tie2, tie1}, time.Time{}, "21", 0, 0, 2, false},
		{"no-inputs", nil, time.Time{}, "", 0, 0, 0, false},
		{"pcapng", [][]byte{ng}, time.Time{}, "", 0, 0, 0, true},
		{"link-mismatch", [][]byte{f1, other}, time.Time{}, "", 0, 0, 0, true},
		{"corrupt-mid", [][]byte{corrupt}, time.Time{}, "", 0, 0, 0, true},
		{"corrupt-first", [][]byte{append(buildPcap(le, false, 1), rh...)}, time.Time{}, "", 0, 0, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, pk, err := mergeOut(t, tc.srcs, tc.cutoff)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := names(pk); got != tc.want {
				t.Fatalf("order = %q, want %q", got, tc.want)
			}
			if st.Dropped != tc.dropped || st.Truncated != tc.truncated || st.Files != tc.files || st.Packets != len(tc.want) {
				t.Fatalf("stats %+v", st)
			}
			if len(pk) > 0 && (!st.First.Equal(pk[0].TS) || !st.Last.Equal(pk[len(pk)-1].TS)) {
				t.Fatalf("first/last %+v", st)
			}
		})
	}
}

func TestMergeWriteError(t *testing.T) {
	f := buildPcap(binary.LittleEndian, false, 1, tpkt{at(1), "A"})
	if _, err := Merge(&failWriter{}, []io.Reader{bytes.NewReader(f)}, time.Time{}); err == nil {
		t.Fatal("expected header error")
	}
	if _, err := Merge(&failWriter{after: 1}, []io.Reader{bytes.NewReader(f)}, time.Time{}); err == nil {
		t.Fatal("expected record error")
	}
}

func TestMergeHeapPop(t *testing.T) {
	h := &mergeHeap{{idx: 1}, {idx: 2}}
	if it := h.Pop().(*mergeItem); it.idx != 2 || h.Len() != 1 {
		t.Fatalf("pop %+v", it)
	}
}
