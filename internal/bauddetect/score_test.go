package bauddetect

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

var allRates = []int{2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400}

func TestSimulationSanity(t *testing.T) {
	// Same rate decodes exactly.
	for _, m := range feModes {
		for _, b := range allRates {
			if got := garble([]byte(bootText), b, b, 1, m); string(got) != bootText {
				t.Fatalf("%s %d: loopback mismatch: %q", m, b, got)
			}
		}
		// A different rate garbles.
		if got := garble([]byte(bootText), 9600, 115200, 1, m); string(got) == bootText {
			t.Fatal("mis-baud decoded cleanly")
		}
	}
	// Raw mode keeps misframed bytes; NUL mode replaces them.
	raw := garble([]byte(bootText), 9600, 19200, 1, feRaw)
	nul := garble([]byte(bootText), 9600, 19200, 1, feNUL)
	if bytes.Count(raw, []byte{0}) >= bytes.Count(nul, []byte{0}) {
		t.Fatalf("raw mode has as many NULs as NUL mode")
	}
}

func TestScorePicksTrueRate(t *testing.T) {
	const delta = 0.15
	for _, mode := range feModes {
		for _, gap := range []int{0, 2, 30} { // back-to-back, typical, sparse output
			for _, text := range []string{bootText, strings.Repeat("Router> show version\r\n", 20)} {
				for _, trueBaud := range allRates {
					scores := map[int]float64{}
					for _, rx := range allRates {
						scores[rx], _ = Score(receive(encode8N1([]byte(text), trueBaud, gap, int64(rx)), rx, mode))
					}
					best := scores[trueBaud]
					if best < 0.8 {
						t.Errorf("%s gap %d true %d: own score %.3f < 0.8", mode, gap, trueBaud, best)
					}
					for rx, s := range scores {
						if rx != trueBaud && best-s < delta {
							t.Errorf("%s gap %d true %d: rx %d scores %.3f, margin %.3f < %.2f (table %s)", mode, gap, trueBaud, rx, s, best-s, delta, table(scores))
						}
					}
				}
			}
		}
	}
}

func table(m map[int]float64) string {
	var b strings.Builder
	for _, r := range allRates {
		fmt.Fprintf(&b, "%d=%.2f ", r, m[r])
	}
	return b.String()
}

func TestScoreCases(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		lo, hi float64
	}{
		{"empty", "", 0, 0},
		{"nul burst", strings.Repeat("\x00", 200), 0, 0.05},
		{"ff burst", strings.Repeat("\xff", 200), 0, 0.05},
		{"high bit noise", strings.Repeat("\x83\x9a\xe7\xf0\xc1\xb5", 30), 0, 0.2},
		{"bare prompt", "login: ", 0.4, 0.8},
		{"probe prompt", "\r\nFGT-LAB-A # ", 0.6, 1},
		{"boot text", bootText, 0.85, 1},
		{"utf8 text", "Välkommen till konsolen — tryck Enter\r\nlogin: ", 0.8, 1},
		{"ansi color", "\x1b[1;32mOK\x1b[0m system ready\r\nswitch# ", 0.75, 1},
		{"long no breaks", strings.Repeat("abcdefgh ", 40), 0.5, 0.9},
		{"symbols no spaces", strings.Repeat("~|{}`^_][", 10), 0, 0.6},
		{"low entropy", strings.Repeat("aaaaaaaa", 10), 0, 0.7},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, bd := Score([]byte(c.in))
			if s < c.lo || s > c.hi {
				t.Fatalf("score %.3f not in [%.2f, %.2f]: %+v", s, c.lo, c.hi, bd)
			}
			if bd.Bytes != len(c.in) {
				t.Fatalf("bytes = %d", bd.Bytes)
			}
		})
	}
	_, bd := Score([]byte("Copyright Cisco\r\nRouter# "))
	if bd.Tokens < 2 || !bd.Prompt || bd.LineBreaks != 2 {
		t.Fatalf("breakdown = %+v", bd)
	}
	_, bd = Score([]byte("\x00\x00\x00\x00ab\xff\xff\xff"))
	if bd.BurstRatio != 7.0/9 || bd.Garbage != 7.0/9 {
		t.Fatalf("bursts = %+v", bd)
	}
	_, bd = Score([]byte("x\xc3("))
	if bd.Garbage == 0 {
		t.Fatalf("invalid utf-8 not garbage: %+v", bd)
	}
	_, bd = Score([]byte(strings.Repeat("y", 300) + "\n"))
	if bd.LineBreaks != 1 {
		t.Fatalf("long line = %+v", bd)
	}
}

func TestPreview(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"login: ", 0, "login: "},
		{"a\r\n\tb\\", 0, `a\r\n\tb\\`},
		{"\x1b[2J\x00\xff", 0, `\x1b[2J\x00\xff`},
		{"abcdef", 3, "abc…"},
		{"é", 0, `\xc3\xa9`},
	}
	for _, c := range cases {
		if got := Preview([]byte(c.in), c.max); got != c.want {
			t.Errorf("Preview(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if got := Preview([]byte(strings.Repeat("x", 500)), 0); len(got) != 160+len("…") {
		t.Fatalf("default max: %d", len(got))
	}
}
