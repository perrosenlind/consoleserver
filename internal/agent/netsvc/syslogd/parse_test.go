package syslogd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "update golden files")

var fixedNow = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func TestParseGolden(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "samples.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	for _, line := range bytes.Split(bytes.TrimRight(raw, "\n"), []byte("\n")) {
		if err := enc.Encode(Parse(line, fixedNow)); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.Join("testdata", "golden", "parsed.jsonl")
	if *update {
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Errorf("parsed output mismatch\n--- got\n%s\n--- want\n%s", out.Bytes(), want)
	}
}

func TestParseCases(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		now  time.Time
		want Message
	}{
		{"3164 full", "<34>Oct 11 22:14:15 mymachine su: 'su root' failed", fixedNow, Message{Format: FormatRFC3164, Facility: 4, Severity: 2,
			Timestamp: time.Date(2025, 10, 11, 22, 14, 15, 0, time.UTC), Hostname: "mymachine", App: "su", Text: "'su root' failed"}},
		{"3164 pid", "<13>Feb  5 17:32:18 192.0.2.20 sshd[1234]: hello\r\n", fixedNow, Message{Format: FormatRFC3164, Facility: 1, Severity: 5,
			Timestamp: time.Date(2026, 2, 5, 17, 32, 18, 0, time.UTC), Hostname: "192.0.2.20", App: "sshd", ProcID: "1234", Text: "hello"}},
		{"3164 year rollover", "<14>Dec 31 23:59:59 h a: x", time.Date(2027, 1, 1, 0, 0, 5, 0, time.UTC), Message{Format: FormatRFC3164, Facility: 1, Severity: 6,
			Timestamp: time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC), Hostname: "h", App: "a", Text: "x"}},
		{"3164 no host", "<30>Oct 11 22:14:15 dhcpd: ack", fixedNow, Message{Format: FormatRFC3164, Facility: 3, Severity: 6,
			Timestamp: time.Date(2025, 10, 11, 22, 14, 15, 0, time.UTC), App: "dhcpd", Text: "ack"}},
		{"3164 no tag", "<14>Oct 11 22:14:15 host just some words", fixedNow, Message{Format: FormatRFC3164, Facility: 1, Severity: 6,
			Timestamp: time.Date(2025, 10, 11, 22, 14, 15, 0, time.UTC), Hostname: "host", Text: "just some words"}},
		{"5424 nil", "<14>1 - - - - - -", fixedNow, Message{Format: FormatRFC5424, Facility: 1, Severity: 6}},
		{"5424 bom", "<165>1 2003-10-11T22:14:15.003Z h.example app 77 ID1 - \xEF\xBB\xBFhi", fixedNow, Message{Format: FormatRFC5424, Facility: 20, Severity: 5,
			Timestamp: time.Date(2003, 10, 11, 22, 14, 15, 3000000, time.UTC), Hostname: "h.example", App: "app", ProcID: "77", MsgID: "ID1", Text: "hi"}},
		{"5424 tz", "<14>1 2003-08-24T05:14:15.000003-07:00 h a - - [x@1 k=\"v\"] m", fixedNow, Message{Format: FormatRFC5424, Facility: 1, Severity: 6,
			Timestamp: time.Date(2003, 8, 24, 12, 14, 15, 3000, time.UTC), Hostname: "h", App: "a", StructuredData: `[x@1 k="v"]`, Text: "m"}},
		{"5424 bad falls back to 3164", "<14>1 notatime host app - - - msg", fixedNow, Message{Format: FormatRFC3164, Facility: 1, Severity: 6, Text: "1 notatime host app - - - msg"}},
		{"raw", "garbage", fixedNow, Message{Format: FormatRaw, Facility: 1, Severity: 5, Text: "garbage"}},
		{"pri too big", "<192>x", fixedNow, Message{Format: FormatRaw, Facility: 1, Severity: 5, Text: "<192>x"}},
		{"pri empty", "<>x", fixedNow, Message{Format: FormatRaw, Facility: 1, Severity: 5, Text: "<>x"}},
		{"pri unterminated", "<1234567", fixedNow, Message{Format: FormatRaw, Facility: 1, Severity: 5, Text: "<1234567"}},
		{"pri non digit", "<1a>x", fixedNow, Message{Format: FormatRaw, Facility: 1, Severity: 5, Text: "<1a>x"}},
		{"invalid utf8", "<14>a: \xff", fixedNow, Message{Format: FormatRFC3164, Facility: 1, Severity: 6, App: "a", Text: "�"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Parse([]byte(tc.in), tc.now)
			if got != tc.want {
				t.Fatalf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestParseSD(t *testing.T) {
	for _, tc := range []struct {
		in, sd, rest string
		ok           bool
	}{
		{"-", "", "", true},
		{"- msg", "", " msg", true},
		{`[a b="c"] m`, `[a b="c"]`, " m", true},
		{`[a b="c\]d"][e]`, `[a b="c\]d"][e]`, "", true},
		{`[a b="]"]`, `[a b="]"]`, "", true},
		{"[]", "", "[]", false},
		{"[open", "", "[open", false},
		{"", "", "", false},
		{"x", "", "x", false},
	} {
		sd, rest, ok := parseSD([]byte(tc.in))
		if ok != tc.ok || (ok && (sd != tc.sd || string(rest) != tc.rest)) {
			t.Errorf("parseSD(%q) = %q %q %v", tc.in, sd, rest, ok)
		}
	}
}

func TestParse3164Time(t *testing.T) {
	for _, in := range []string{"Oct 11 22:14", "Oct-11 22:14:15", "Oct xx 22:14:15", "Oct 11 2x:14:15", "Oct 11 22:61:15", "Oct  0 22:14:15"} {
		if _, _, ok := parse3164Time([]byte(in), fixedNow); ok {
			t.Errorf("%q should fail", in)
		}
	}
	ts, rest, ok := parse3164Time([]byte("Mar  1 12:00:00"), fixedNow)
	if !ok || len(rest) != 0 || !ts.Equal(fixedNow) {
		t.Fatalf("%v %q %v", ts, rest, ok)
	}
}

func TestNames(t *testing.T) {
	if len(SeverityNames) != 8 || len(FacilityNames) != 24 || FacilityNames[16] != "local0" {
		t.Fatal("name tables")
	}
}

func frames(t *testing.T, in string, max int) ([]string, []error) {
	t.Helper()
	r := bufio.NewReaderSize(strings.NewReader(in), 16)
	var out []string
	var errs []error
	for i := 0; i < 20; i++ {
		f, err := readFrame(r, max)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			errs = append(errs, err)
			if errors.Is(err, errOversize) {
				continue
			}
			break
		}
		out = append(out, string(f))
	}
	return out, errs
}

func TestReadFrame(t *testing.T) {
	for _, tc := range []struct {
		name   string
		in     string
		max    int
		frames []string
		errs   []error
	}{
		{"lf", "<14>a\n<14>b\n", 100, []string{"<14>a\n", "<14>b\n"}, nil},
		{"lf eof tail", "<14>a\n<14>tail", 100, []string{"<14>a\n", "<14>tail"}, nil},
		{"octet", "6 <14>ab5 <14>c", 100, []string{"<14>ab", "<14>c"}, nil},
		{"octet long spans buffer", "40 <14>" + strings.Repeat("x", 36), 100, []string{"<14>" + strings.Repeat("x", 36)}, nil},
		{"lf long spans buffer", "<14>" + strings.Repeat("y", 40) + "\nnext\n", 100, []string{"<14>" + strings.Repeat("y", 40) + "\n", "next\n"}, nil},
		{"octet oversize skipped", "20 " + strings.Repeat("z", 20) + "3 abc", 10, []string{"abc"}, []error{errOversize}},
		{"lf oversize skipped", strings.Repeat("q", 40) + "\nok\n", 10, []string{"ok\n"}, []error{errOversize}},
		{"lf oversize at eof", strings.Repeat("q", 40), 10, nil, []error{errOversize}},
		{"bad octet", "12x abc", 100, nil, []error{errBadFrame}},
		{"octet too many digits", "1234567890123 x", 100, nil, []error{errBadFrame}},
		{"octet truncated", "10 abc", 100, nil, []error{io.ErrUnexpectedEOF}},
		{"octet discard truncated", "50 abc", 10, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, errs := frames(t, tc.in, tc.max)
			if strings.Join(got, "|") != strings.Join(tc.frames, "|") {
				t.Fatalf("frames %q want %q", got, tc.frames)
			}
			if len(errs) != len(tc.errs) {
				t.Fatalf("errs %v want %v", errs, tc.errs)
			}
			for i := range errs {
				if !errors.Is(errs[i], tc.errs[i]) {
					t.Fatalf("err %v want %v", errs[i], tc.errs[i])
				}
			}
		})
	}
}
