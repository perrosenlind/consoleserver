package textline

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestStripString(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"plain", "hello", "hello"},
		{"csi color", "\x1b[1;31merror\x1b[0m done", "error done"},
		{"osc title bel", "\x1b]0;title\x07prompt#", "prompt#"},
		{"osc title st", "\x1b]2;t\x1b\\x", "x"},
		{"dcs", "\x1bPq#0;2;0;0;0\x1b\\after", "after"},
		{"apc", "\x1b_data\x1b\\a", "a"},
		{"two byte", "\x1b7a\x1b8b\x1bMc", "abc"},
		{"intermediate", "\x1b(Bx\x1b)0y", "xy"},
		{"esc esc", "\x1b\x1b[2Jz", "z"},
		{"csi cancelled", "\x1b[12\x18ok", "ok"},
		{"csi restart esc", "\x1b[12\x1b[mok", "ok"},
		{"string esc esc", "\x1b]0;a\x1b\x1b\\b", "b"},
		{"string esc other", "\x1b]0;a\x1bxmore\x07c", "c"},
		{"inter control", "\x1b(\nq", "q"},
		{"inter esc", "\x1b(\x1b[mq", "q"},
		{"controls kept", "a\r\nb\tc", "a\r\nb\tc"},
		{"c1 kept", "a\x9bb", "a\x9bb"},
		{"utf8", "h\xc3\xa5j", "h\xc3\xa5j"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := StripString(c.in); got != c.want {
				t.Fatalf("StripString(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestStripperSplitAcrossCalls(t *testing.T) {
	in := "ab\x1b[1;32mcd\x1b]0;title\x07ef"
	for split := 0; split <= len(in); split++ {
		var s Stripper
		out := s.Strip(nil, []byte(in[:split]))
		out = s.Strip(out, []byte(in[split:]))
		if string(out) != "abcdef" {
			t.Fatalf("split %d: got %q", split, out)
		}
	}
	var s Stripper
	s.Strip(nil, []byte("\x1b[1"))
	s.Reset()
	if got := string(s.Strip(nil, []byte("m"))); got != "m" {
		t.Fatalf("after reset got %q", got)
	}
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("boom") }

func TestStripWriter(t *testing.T) {
	var b bytes.Buffer
	w := NewStripWriter(&b)
	for _, p := range []string{"a\x1b[", "31mb", "\x1b[0m", "c\n"} {
		n, err := w.Write([]byte(p))
		if err != nil || n != len(p) {
			t.Fatalf("Write(%q) = %d, %v", p, n, err)
		}
	}
	if b.String() != "abc\n" {
		t.Fatalf("got %q", b.String())
	}
	if _, err := NewStripWriter(errWriter{}).Write([]byte("x")); err == nil {
		t.Fatal("expected error")
	}
	// Nothing visible: underlying writer is not called (so no error).
	if _, err := NewStripWriter(errWriter{}).Write([]byte("\x1b[m")); err != nil {
		t.Fatal(err)
	}
	big := NewStripWriter(&bytes.Buffer{})
	if _, err := big.Write(bytes.Repeat([]byte("x"), 128<<10)); err != nil || big.buf != nil {
		t.Fatalf("large buffer kept: %v", err)
	}
}

func collect(a *Assembler, feeds ...struct {
	ts   int64
	data string
}) []Line {
	var out []Line
	for _, f := range feeds {
		a.Feed(f.ts, []byte(f.data), func(l Line) { out = append(out, l) })
	}
	return out
}

type feed = struct {
	ts   int64
	data string
}

func TestAssembler(t *testing.T) {
	a := NewAssembler(0)
	if a.MaxLine != DefaultMaxLine {
		t.Fatalf("default MaxLine = %d", a.MaxLine)
	}
	lines := collect(a,
		feed{1, "hel"},
		feed{2, "lo\r\nwor"},
		feed{3, "ld\x1b[0m\tx\b!\n"},
		feed{4, "\n"},
		feed{5, "\x7fpartial"},
	)
	want := []Line{{TS: 1, Text: "hello"}, {TS: 2, Text: "world !"}, {TS: 4, Text: ""}}
	if len(lines) != len(want) {
		t.Fatalf("lines = %+v", lines)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("line %d = %+v, want %+v", i, lines[i], want[i])
		}
	}
	if a.Partial() != "partial" {
		t.Fatalf("partial = %q", a.Partial())
	}
	var flushed []Line
	a.Flush(func(l Line) { flushed = append(flushed, l) })
	if len(flushed) != 1 || flushed[0] != (Line{TS: 5, Text: "partial"}) {
		t.Fatalf("flush = %+v", flushed)
	}
	a.Flush(func(l Line) { t.Fatal("empty flush emitted") })
	a.Feed(6, []byte("x\x1b["), func(Line) {})
	a.Reset()
	if a.Partial() != "" {
		t.Fatal("reset kept text")
	}
	got := collect(a, feed{7, "m\n"})
	if len(got) != 1 || got[0].Text != "m" || got[0].TS != 7 {
		t.Fatalf("after reset: %+v", got)
	}
}

func TestAssemblerBound(t *testing.T) {
	a := NewAssembler(4)
	lines := collect(a, feed{1, "abcdefghij"}, feed{2, "k\n"})
	if len(lines) != 3 {
		t.Fatalf("lines = %+v", lines)
	}
	if lines[0] != (Line{TS: 1, Text: "abcd", Split: true}) || lines[1] != (Line{TS: 1, Text: "efgh", Split: true}) {
		t.Fatalf("split lines = %+v", lines)
	}
	if lines[2].Text != "ijk" || lines[2].Split {
		t.Fatalf("tail = %+v", lines[2])
	}
	// Scratch buffer is released after a huge feed.
	b := NewAssembler(0)
	b.Feed(1, []byte(strings.Repeat("y", 100<<10)), func(Line) {})
	if b.scratch != nil {
		t.Fatal("scratch kept")
	}
}
