package trigger

import (
	"reflect"
	"strings"
	"testing"
)

func feedAll(a *LineAssembler, chunks ...string) []string {
	var out []string
	for _, c := range chunks {
		a.Feed([]byte(c), func(l string) { out = append(out, l) })
	}
	return out
}

func TestLineAssembler(t *testing.T) {
	tests := []struct {
		name    string
		chunks  []string
		want    []string
		partial string
	}{
		{"simple", []string{"hello\r\nworld\n"}, []string{"hello", "world"}, ""},
		{"split line", []string{"ker", "nel pa", "nic\n"}, []string{"kernel panic"}, ""},
		{"partial kept", []string{"abc\nde"}, []string{"abc"}, "de"},
		{"csi color", []string{"\x1b[1;31mERROR\x1b[0m done\n"}, []string{"ERROR done"}, ""},
		{"csi split across frames", []string{"Ker\x1b[", "1;3", "1mnel\x1b[0", "m panic\n"}, []string{"Kernel panic"}, ""},
		{"esc split at ESC byte", []string{"a\x1b", "[2Kb\n"}, []string{"ab"}, ""},
		{"osc title bel", []string{"\x1b]0;my title\x07prompt\n"}, []string{"prompt"}, ""},
		{"osc title st split", []string{"\x1b]2;ti", "tle\x1b", "\\x\n"}, []string{"x"}, ""},
		{"dcs", []string{"\x1bPq#0;2;0\x1b\\y\n"}, []string{"y"}, ""},
		{"charset designation", []string{"\x1b(Bz\n"}, []string{"z"}, ""},
		{"two byte esc", []string{"\x1b7a\x1b8\n"}, []string{"a"}, ""},
		{"backspace", []string{"abx\bc\n"}, []string{"abc"}, ""},
		{"backspace on empty", []string{"\b\x7fa\n"}, []string{"a"}, ""},
		{"tab to space", []string{"a\tb\n"}, []string{"a b"}, ""},
		{"other controls dropped", []string{"a\x00\x07b\n"}, []string{"ab"}, ""},
		{"csi aborted by esc", []string{"\x1b[12\x1b[0mq\n"}, []string{"q"}, ""},
		{"osc esc esc", []string{"\x1b]0;t\x1b\x1b\\r\n"}, []string{"r"}, ""},
		{"utf8 kept", []string{"läge ✓\n"}, []string{"läge ✓"}, ""},
		{"empty lines", []string{"\n\r\n"}, []string{"", ""}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := NewLineAssembler(0)
			got := feedAll(a, tc.chunks...)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("lines = %q, want %q", got, tc.want)
			}
			if a.Partial() != tc.partial {
				t.Fatalf("partial = %q, want %q", a.Partial(), tc.partial)
			}
		})
	}
}

func TestLineAssemblerMaxLine(t *testing.T) {
	a := NewLineAssembler(4)
	got := feedAll(a, "abcdefghij\n")
	want := []string{"abcd", "efgh", "ij"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}
	if NewLineAssembler(-1).MaxLine != DefaultMaxLine {
		t.Fatal("default max line not applied")
	}
}

func TestLineAssemblerReset(t *testing.T) {
	a := NewLineAssembler(0)
	feedAll(a, "partial\x1b[31")
	a.Reset()
	got := feedAll(a, "mfresh\n")
	if !reflect.DeepEqual(got, []string{"mfresh"}) {
		t.Fatalf("after reset: %q", got)
	}
}

func TestStripANSI(t *testing.T) {
	tests := map[string]string{
		"":                           "",
		"plain":                      "plain",
		"\x1b[32mok\x1b[0m":          "ok",
		"a\r\nb\n":                   "a\nb\n",
		"line1\n\x1b[1mline2\x1b[0m": "line1\nline2",
		"\n":                         "\n",
	}
	for in, want := range tests {
		if got := StripANSI(in); got != want {
			t.Errorf("StripANSI(%q) = %q, want %q", in, got, want)
		}
	}
	long := strings.Repeat("x", 10000)
	if StripANSI(long) != long {
		t.Fatal("long input altered")
	}
}
