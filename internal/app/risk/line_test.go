package risk

import "testing"

func TestRiskLineEditor(t *testing.T) {
	tests := []struct {
		name      string
		in        string
		want      string
		uncertain bool
	}{
		{"plain", "reboot", "reboot", false},
		{"bs", "rebooX\bt", "reboot", false},
		{"del", "rebooX\x7ft", "reboot", false},
		{"bs empty", "\b", "", false},
		{"utf8", "aé\x7f", "a", false},
		{"ctrl-u resets uncertainty", "x\t\x15reboot", "reboot", false},
		{"ctrl-w", "execute  foo \x17reboot", "execute  reboot", false},
		{"csi", "a\x1b[Ab", "ab", true},
		{"csi params", "a\x1b[2;3Hb", "ab", true},
		{"ss3", "a\x1bOBb", "ab", true},
		{"osc bel", "a\x1b]0;x\x07b", "ab", true},
		{"osc esc", "a\x1b]0;x\x1b\\b", "ab", true},
		{"alt", "a\x1bfb", "ab", true},
		{"tab", "exe\t", "exe\t", true},
		{"ctrl-p", "\x10", "", true},
	}
	for _, tt := range tests {
		l := lineEditor{}
		for i := 0; i < len(tt.in); i++ {
			l.feed(tt.in[i])
		}
		if string(l.buf) != tt.want || l.uncertain != tt.uncertain {
			t.Errorf("%s: %q uncertain=%v", tt.name, l.buf, l.uncertain)
		}
	}
	l := lineEditor{max: 3}
	for _, c := range []byte("abcdef") {
		l.feed(c)
	}
	if string(l.buf) != "abc" || !l.uncertain {
		t.Fatalf("max: %q %v", l.buf, l.uncertain)
	}
	c := l.clone()
	c.feed(cBS)
	if string(l.buf) != "abc" || string(c.buf) != "ab" {
		t.Fatal("clone shares buffer")
	}
	l.reset()
	if len(l.buf) != 0 || l.uncertain {
		t.Fatal("reset")
	}
}

func TestDisplayLine(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"echo", "FGT # show", "FGT # show"},
		{"newline resets", "old\r\nFGT # x", "FGT # x"},
		{"cr overwrite", "abcdef\rXY", "XYcdef"},
		{"bs erase", "abc\b \b", "ab"},
		{"bs at 0", "\ba", "a"},
		{"erase to end", "abcdef\r\x1b[Kxy", "xy"},
		{"erase to end explicit", "abcdef\b\b\b\x1b[0K", "abc"},
		{"erase to start", "abcdef\b\b\x1b[1K", "    ef"},
		{"erase line", "abc\x1b[2K", ""},
		{"cursor left/right", "abcd\x1b[2DX\x1b[CY", "abXdY"},
		{"cursor left default and floor", "ab\x1b[D\x1b[9DZ", "Zb"},
		{"right past end pads", "a\x1b[3Cb", "a   b"},
		{"right zero param", "a\x1b[0Cb", "a b"},
		{"column", "abcdef\x1b[3GZ", "abZdef"},
		{"column zero", "abc\x1b[0GZ", "Zbc"},
		{"delete chars", "abcdef\x1b[4D\x1b[2P", "abef"},
		{"delete default", "abc\b\b\x1b[P", "ac"},
		{"delete past end", "abc\x1b[P", "abc"},
		{"insert blanks", "abcd\b\b\x1b[2@", "ab  cd"},
		{"insert default", "ab\b\x1b[@", "a b"},
		{"insert at end", "ab\x1b[@", "ab"},
		{"history redraw", "R1#show ver\r\x1b[KR1#reload", "R1#reload"},
		{"tab stops", "a\tb", "a       b"},
		{"bell ignored", "a\x07b", "ab"},
		{"sgr ignored", "\x1b[1;31mred\x1b[0m", "red"},
		{"multi params", "abc\x1b[1;2D", "abc"},
		{"osc", "\x1b]0;title\x07x", "x"},
		{"osc esc", "\x1b]0;t\x1b\\x", "x"},
		{"other esc", "\x1b7x", "x"},
		{"trailing blanks trimmed", "ab   ", "ab"},
	}
	for _, tt := range tests {
		d := displayLine{}
		d.feed([]byte(tt.in))
		if got := d.text(); got != tt.want {
			t.Errorf("%s: %q want %q", tt.name, got, tt.want)
		}
	}
	d := displayLine{max: 4}
	d.feed([]byte("abcdefgh"))
	if d.text() != "abcd" {
		t.Fatalf("max %q", d.text())
	}
	d.feed([]byte("\x1b[9C\x1b[9G"))
	if d.cur != 4 {
		t.Fatalf("cursor clamp %d", d.cur)
	}
	d.feed([]byte("\r\x1b[3@"))
	if len(d.buf) != 4 {
		t.Fatalf("insert clamp %q", d.buf)
	}
	d.params = d.params[:0]
	d.feed([]byte("\x1b[11111111111111111111111111D"))
	if d.esc != escNone {
		t.Fatal("long params")
	}
}

func TestLineCandidates(t *testing.T) {
	has := func(c []string, w string) bool {
		for _, x := range c {
			if x == w {
				return true
			}
		}
		return false
	}
	tests := []struct {
		in   string
		want []string // must be among the candidates
		tail string
	}{
		{"FGT-LAB-A # execute reboot", []string{"FGT-LAB-A # execute reboot", "execute reboot"}, "execute reboot"},
		{"R1#reload", []string{"reload"}, "reload"},
		{"R1> enable", []string{"enable"}, "enable"},
		{"user@host:~$ rm -rf x", []string{"rm -rf x", "~$ rm -rf x"}, "~$ rm -rf x"},
		{"[edit] root% x", []string{"root% x", "x"}, "root% x"},
		{"FGT-LAB-A login: execute factoryreset", []string{"execute factoryreset"}, "execute factoryreset"},
		{"[admin@MikroTik] > /system reset-configuration", []string{"/system reset-configuration"}, "> /system reset-configuration"},
		{"a # b > c", []string{"b > c", "c"}, "b > c"},
		{"no prompt", []string{"no prompt"}, ""},
		{"FGT-LAB-A login: ", []string{"FGT-LAB-A login:"}, ""},
	}
	for _, tc := range tests {
		c := lineCandidates(tc.in)
		for _, w := range tc.want {
			if !has(c, w) {
				t.Errorf("lineCandidates(%q) = %q, missing %q", tc.in, c, w)
			}
		}
		if got := longestTail(c); got != tc.tail {
			t.Errorf("longestTail(%q) = %q want %q", tc.in, got, tc.tail)
		}
	}
	if lineCandidates("   ") != nil || longestTail(nil) != "" {
		t.Fatal("blank")
	}
	// no duplicates
	if c := lineCandidates("a # b"); len(c) != 2 {
		t.Fatalf("dupes %q", c)
	}
}
