// Package bauddetect implements automatic baud-rate detection (§7): a
// readability score for a received byte sample and an orchestrator that
// tries candidate rates on a Port, ranks them and recommends one.
//
// Text received at the wrong rate is garbled in characteristic ways: a
// receiver faster than the sender sees long low start bits as 0x00 with
// framing errors (Linux delivers those as NUL in raw mode), one slower than
// the sender merges several characters into one byte and sets the high bit
// often. The score rewards printable ASCII, line structure, plausible
// entropy, word-like text and common prompt/banner tokens, and penalises
// NUL/0xFF bursts, invalid high-bit bytes and stray control characters.
package bauddetect

import (
	"bytes"
	"math"
	"unicode/utf8"
)

// Breakdown explains a score. Ratios are fractions of the sample size.
type Breakdown struct {
	Bytes      int     `json:"bytes"`
	Printable  float64 `json:"printable"`   // printable ASCII, CR/LF/TAB, ESC, valid UTF-8
	Garbage    float64 `json:"garbage"`     // NUL, 0xFF, invalid high-bit bytes, stray C0 controls
	BurstRatio float64 `json:"burst_ratio"` // bytes in NUL/0xFF runs of 3 or more
	LineBreaks int     `json:"line_breaks"` // CR + LF count
	Entropy    float64 `json:"entropy"`     // Shannon entropy, bits per byte
	Wordiness  float64 `json:"wordiness"`   // letters, digits and spaces among printable ASCII
	Tokens     int     `json:"tokens"`      // prompt/banner tokens found
	Prompt     bool    `json:"prompt"`      // sample ends like a shell/CLI prompt
}

// tokens are common prompt and banner words (matched case-insensitively).
var tokens = [][]byte{
	[]byte("login:"), []byte("password:"), []byte("username:"), []byte("user name:"),
	[]byte("press any key"), []byte("press enter"), []byte("press return"),
	[]byte("copyright"), []byte("version"), []byte("welcome"), []byte("console"),
	[]byte("u-boot"), []byte("bios"), []byte("bootloader"), []byte("booting"), []byte("kernel"),
	[]byte("linux"), []byte("debian"), []byte("ubuntu"), []byte("busybox"), []byte("starting"),
	[]byte("cisco"), []byte("fortigate"), []byte("fortiswitch"), []byte("fortios"), []byte("juniper"),
	[]byte("junos"), []byte("arista"), []byte("mikrotik"), []byte("routeros"), []byte("huawei"),
	[]byte("aruba"), []byte("procurve"), []byte("palo alto"), []byte("netgear"), []byte("ubiquiti"),
	[]byte("switch"), []byte("router"), []byte("firewall"), []byte("system"), []byte("serial"),
	[]byte("interface"), []byte("error"), []byte("ready"),
}

// maxTokenScore caps token contributions.
const tokenWeight = 0.5

// Score rates how readable sample is as console output, from 0 (garbage or
// silence) to 1 (clean text).
func Score(sample []byte) (float64, Breakdown) {
	n := len(sample)
	bd := Breakdown{Bytes: n}
	if n == 0 {
		return 0, bd
	}
	var good, garbage, ascii, wordy, burst int
	var hist [256]int
	run, runByte := 0, byte(0)
	flushRun := func() {
		if run >= 3 {
			burst += run
		}
		run = 0
	}
	for i := 0; i < n; {
		c := sample[i]
		hist[c]++
		if c == 0x00 || c == 0xFF {
			if run > 0 && runByte == c {
				run++
			} else {
				flushRun()
				run, runByte = 1, c
			}
		} else {
			flushRun()
		}
		switch {
		case c >= 0x20 && c <= 0x7e:
			good++
			ascii++
			if c == ' ' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
				wordy++
			}
		case c == '\r' || c == '\n':
			good++
			bd.LineBreaks++
		case c == '\t' || c == 0x1b || c == 0x07 || c == 0x08:
			good++
		case c >= 0xC2 && c <= 0xF4:
			r, size := utf8.DecodeRune(sample[i:])
			if r != utf8.RuneError && size > 1 {
				good += size
				for j := 1; j < size; j++ {
					hist[sample[i+j]]++
				}
				i += size
				continue
			}
			garbage++
		default: // NUL, 0xFF, other C0, stray continuation / invalid high bytes, DEL
			garbage++
		}
		i++
	}
	flushRun()

	bd.Printable = float64(good) / float64(n)
	bd.Garbage = float64(garbage) / float64(n)
	bd.BurstRatio = float64(burst) / float64(n)
	if ascii > 0 {
		bd.Wordiness = float64(wordy) / float64(ascii)
	}
	for _, c := range hist {
		if c > 0 {
			p := float64(c) / float64(n)
			bd.Entropy -= p * math.Log2(p)
		}
	}
	lower := bytes.ToLower(sample)
	for _, t := range tokens {
		if bytes.Contains(lower, t) {
			bd.Tokens++
		}
	}
	if tail := bytes.TrimRight(sample, " "); len(tail) > 0 {
		switch tail[len(tail)-1] {
		case '#', '>', '$', ':', '%', ']':
			bd.Prompt = len(tail) >= 2 && tail[len(tail)-2] >= 0x20 && tail[len(tail)-2] <= 0x7e
		}
	}

	// Line structure.
	var lineScore float64
	switch {
	case bd.LineBreaks > 0:
		lineScore = 1
		if avg := float64(n) / float64(bd.LineBreaks); avg > 200 {
			lineScore = 0.5
		}
	case n < 40:
		lineScore = 0.5 // a bare prompt such as "login: "
	}
	// Entropy plausibility (English/CLI text is ~3-5 bits/byte). Short
	// samples cannot reach high entropy, so they get a neutral value.
	entScore := 0.7
	if n >= 32 {
		switch h := bd.Entropy; {
		case h >= 2.5 && h <= 5.8:
			entScore = 1
		case h < 2.5:
			entScore = clamp((h-1)/1.5, 0, 1)
		default:
			entScore = clamp((7-h)/1.2, 0, 1)
		}
	}
	// Word-like text: mostly letters, digits and spaces, and some spaces.
	wordScore := clamp((bd.Wordiness-0.5)/0.35, 0, 1)
	if n >= 32 && hist[' '] == 0 {
		wordScore *= 0.6
	}
	tokScore := clamp(float64(bd.Tokens)*tokenWeight, 0, 1)
	if bd.Prompt {
		tokScore = clamp(tokScore+0.3, 0, 1)
	}

	quality := 0.40*bd.Printable + 0.15*lineScore + 0.15*entScore + 0.15*wordScore + 0.15*tokScore
	penalty := clamp(1.5*bd.Garbage+bd.BurstRatio, 0, 1)
	size := clamp(0.5+float64(n)/40, 0, 1)
	return clamp(quality*(1-penalty)*size, 0, 1), bd
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// Preview renders up to max bytes of sample as safe printable ASCII: CR,
// LF and TAB become \r, \n, \t and every other non-printable byte \xNN, so
// a preview can never inject terminal escapes into a UI (threat T6).
func Preview(sample []byte, max int) string {
	if max <= 0 {
		max = 160
	}
	var b bytes.Buffer
	const hex = "0123456789abcdef"
	for _, c := range sample {
		if b.Len() >= max {
			b.WriteString("…")
			break
		}
		switch {
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\t':
			b.WriteString(`\t`)
		case c == '\\':
			b.WriteString(`\\`)
		case c >= 0x20 && c <= 0x7e:
			b.WriteByte(c)
		default:
			b.WriteString(`\x`)
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0xF])
		}
	}
	return b.String()
}
