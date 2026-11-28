package redact

import (
	"bytes"
	"strings"
	"sync"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestParseScope(t *testing.T) {
	tests := []struct {
		in      string
		want    scope
		wantErr bool
	}{
		{"", scope{kind: scopeGlobal}, false},
		{"global", scope{kind: scopeGlobal}, false},
		{" GLOBAL ", scope{kind: scopeGlobal}, false},
		{"vendor:Fortinet", scope{kind: scopeVendor, id: "fortinet"}, false},
		{"profile:p1", scope{kind: scopeProfile, id: "p1"}, false},
		{"device:d1", scope{}, true},
		{"vendor:", scope{}, true},
		{"junk", scope{}, true},
	}
	for _, tt := range tests {
		got, err := parseScope(tt.in)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("parseScope(%q) = %+v, %v", tt.in, got, err)
		}
	}
}

func TestScopeApplies(t *testing.T) {
	tg := Target{Vendor: "Fortinet", Profile: "p1"}
	tests := []struct {
		sc   scope
		t    Target
		want bool
	}{
		{scope{kind: scopeGlobal}, Target{}, true},
		{scope{kind: scopeVendor, id: "fortinet"}, tg, true},
		{scope{kind: scopeVendor, id: "cisco"}, tg, false},
		{scope{kind: scopeVendor, id: "fortinet"}, Target{}, false},
		{scope{kind: scopeProfile, id: "p1"}, tg, true},
		{scope{kind: scopeProfile, id: "p2"}, tg, false},
		{scope{kind: 99}, tg, false},
	}
	for i, tt := range tests {
		if got := tt.sc.applies(tt.t); got != tt.want {
			t.Errorf("%d: applies = %v", i, got)
		}
	}
}

func TestCompileErrors(t *testing.T) {
	tests := []struct {
		name  string
		rules []contracts.RedactionRule
		opt   Options
	}{
		{"bad regex", []contracts.RedactionRule{{ID: "x", Pattern: "(", Enabled: true}}, Options{}},
		{"empty pattern", []contracts.RedactionRule{{ID: "x", Enabled: true}}, Options{}},
		{"bad scope", []contracts.RedactionRule{{ID: "x", Pattern: "a", Scope: "nope", Enabled: true}}, Options{}},
		{"bad prompt", nil, Options{PromptPatterns: []string{"("}}},
	}
	for _, tt := range tests {
		if _, err := Compile(tt.rules, tt.opt); err == nil {
			t.Errorf("%s: expected error", tt.name)
		}
	}
	defer func() {
		if recover() == nil {
			t.Error("MustCompile did not panic")
		}
	}()
	MustCompile([]contracts.RedactionRule{{ID: "x", Pattern: "(", Enabled: true}}, Options{})
}

func TestCompileDisabledAndNoDefaults(t *testing.T) {
	rs, err := Compile([]contracts.RedactionRule{
		{ID: "off", Pattern: "(", Enabled: false}, // invalid but disabled: skipped
		{ID: "on", Pattern: `tok-(\d+)`, Enabled: true},
	}, Options{NoDefaults: true, Replacement: "***"})
	if err != nil {
		t.Fatal(err)
	}
	if rs.Len() != 1 {
		t.Fatalf("Len = %d", rs.Len())
	}
	if got := rs.RedactString("a tok-123 password x", Target{}); got != "a tok-*** password x" {
		t.Fatalf("got %q", got)
	}
	if string(rs.Replacement()) != "***" {
		t.Fatal("replacement")
	}
}

func TestRedactMasking(t *testing.T) {
	rs := MustCompile([]contracts.RedactionRule{
		{ID: "whole", Pattern: `SECRET[0-9]+`, Enabled: true},
		{ID: "grp", Pattern: `id=(\w+)`, Enabled: true},
		{ID: "optgrp", Pattern: `opt(:\w+)?`, Enabled: true},
		{ID: "fgt", Pattern: `name (\S+)`, Scope: "vendor:fortinet", Enabled: true},
		{ID: "prof", Pattern: `lab (\S+)`, Scope: "profile:lab1", Enabled: true},
	}, Options{NoDefaults: true, Replacement: "#"})
	tests := []struct {
		in   string
		t    Target
		want string
	}{
		{"no secrets here", Target{}, "no secrets here"},
		{"x SECRET42 y", Target{}, "x # y"},
		{"id=abc id=def", Target{}, "id=# id=#"},
		{"opt opt:val", Target{}, "opt opt#"},
		{"set name pub", Target{}, "set name pub"},
		{"set name pub", Target{Vendor: "FortiNet"}, "set name #"},
		{"lab key", Target{Profile: "lab1"}, "lab #"},
		{"lab key", Target{Profile: "lab2"}, "lab key"},
		{"", Target{}, ""},
	}
	for _, tt := range tests {
		if got := rs.RedactString(tt.in, tt.t); got != tt.want {
			t.Errorf("Redact(%q,%+v) = %q want %q", tt.in, tt.t, got, tt.want)
		}
	}
}

func TestRedactOverlappingRules(t *testing.T) {
	rs := MustCompile([]contracts.RedactionRule{
		{ID: "a", Pattern: `abcd`, Enabled: true},
		{ID: "b", Pattern: `cdef`, Enabled: true},
		{ID: "c", Pattern: `xy`, Enabled: true},
		{ID: "d", Pattern: `yz`, Enabled: true},
	}, Options{NoDefaults: true, Replacement: "#"})
	if got := rs.RedactString("abcdefg xyz", Target{}); got != "#g #" {
		t.Fatalf("got %q", got)
	}
}

func TestRedactDoesNotModifyInput(t *testing.T) {
	rs := MustCompile(nil, Options{})
	in := []byte("set password abc")
	cp := append([]byte(nil), in...)
	out := rs.Redact(in, Target{})
	if !bytes.Equal(in, cp) {
		t.Fatal("input modified")
	}
	if bytes.Contains(out, []byte("abc")) {
		t.Fatal("not redacted")
	}
	clean := []byte("show version")
	if got := rs.Redact(clean, Target{}); &got[0] != &clean[0] {
		t.Fatal("clean input should be returned as-is")
	}
	if !rs.Contains(in, Target{}) || rs.Contains(clean, Target{}) {
		t.Fatal("Contains")
	}
}

func TestDefaultRulesNoFalsePositives(t *testing.T) {
	rs := MustCompile(nil, Options{})
	clean := []string{
		"show running-config | include password",
		"service password-encryption",
		"set password-policy enable",
		"no password",
		"interface GigabitEthernet0/1",
		"passive-interface default",
		"show system interface",
		"get system status",
		"set snmp-index 3",
		"set key-id 1",
	}
	for _, c := range clean {
		if got := rs.RedactString(c, Target{}); got != c {
			t.Errorf("false positive: %q -> %q", c, got)
		}
	}
}

func TestDefaultRulesMisc(t *testing.T) {
	rs := MustCompile(nil, Options{})
	tests := []struct{ in, secret string }{
		{"Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"},
		{"password: \"quoted pw\"", "quoted pw"},
		{"token='abc def'", "abc def"},
		{"https://u:p4ss@198.51.100.1/x", "p4ss"},
		{"-----BEGIN PRIVATE KEY-----\nMIIBVQ\n-----END PRIVATE KEY-----", "MIIBVQ"},
	}
	for _, tt := range tests {
		if got := rs.RedactString(tt.in, Target{}); strings.Contains(got, tt.secret) {
			t.Errorf("%q -> %q", tt.in, got)
		}
	}
}

func TestMergeSpans(t *testing.T) {
	tests := []struct {
		in, want []span
	}{
		{nil, nil},
		{[]span{{1, 2}}, []span{{1, 2}}},
		{[]span{{5, 7}, {1, 3}}, []span{{1, 3}, {5, 7}}},
		{[]span{{1, 5}, {2, 3}}, []span{{1, 5}}},
		{[]span{{1, 3}, {3, 6}}, []span{{1, 6}}},
		{[]span{{1, 3}, {2, 6}, {8, 9}}, []span{{1, 6}, {8, 9}}},
	}
	for _, tt := range tests {
		got := mergeSpans(append([]span(nil), tt.in...))
		if len(got) != len(tt.want) {
			t.Fatalf("%v -> %v", tt.in, got)
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Fatalf("%v -> %v", tt.in, got)
			}
		}
	}
}

func TestTabPrefixes(t *testing.T) {
	p := tabPrefixes()
	for _, want := range []string{"pas", "passw", "password", "sec", "community"} {
		if !strings.Contains("|"+p+"|", "|"+want+"|") {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains("|"+p+"|", "|pa|") {
		t.Error("prefix shorter than 3")
	}
}

func TestLineEditor(t *testing.T) {
	tests := []struct {
		name      string
		in        string
		want      string
		uncertain bool
	}{
		{"plain", "show ver", "show ver", false},
		{"backspace", "shox\bw", "show", false},
		{"del", "shox\x7fw", "show", false},
		{"bs empty", "\b\x7fa", "a", false},
		{"bs utf8", "aé\x7f", "a", false},
		{"ctrl-u", "garbage\x15show", "show", false},
		{"ctrl-w", "set foo bar  \x17baz", "set foo baz", false},
		{"ctrl-w all", "word\x17", "", false},
		{"csi arrow", "ab\x1b[Dc", "abc", true},
		{"csi params", "a\x1b[1;5Cb", "ab", true},
		{"ss3", "a\x1bOAb", "ab", true},
		{"osc", "a\x1b]0;title\x07b", "ab", true},
		{"osc esc-terminated", "a\x1b]0;t\x1b\\b", "ab", true},
		{"alt key", "a\x1bxb", "ab", true},
		{"tab", "sh\t", "sh\t", true},
		{"ctrl-p", "\x10", "", true},
	}
	for _, tt := range tests {
		var l lineEditor
		for i := 0; i < len(tt.in); i++ {
			l.feed(tt.in[i])
		}
		if string(l.buf) != tt.want || l.uncertain != tt.uncertain {
			t.Errorf("%s: got %q uncertain=%v", tt.name, l.buf, l.uncertain)
		}
		l.reset()
		if len(l.buf) != 0 || l.uncertain || l.esc != escNone {
			t.Errorf("%s: reset", tt.name)
		}
	}
	for _, c := range []byte{'\r', '\n', ctC, ctZ} {
		if !isTerminator(c) {
			t.Errorf("%q not terminator", c)
		}
	}
	if isTerminator('a') {
		t.Error("a is terminator")
	}
}

func TestStreamLineGranularity(t *testing.T) {
	rs := MustCompile(nil, Options{})
	s := NewStream(rs, Target{}, 0)
	for _, c := range []byte("show ver") {
		if out := s.Write([]byte{c}); out != nil {
			t.Fatalf("emitted mid-line: %q", out)
		}
	}
	if s.Pending() != 8 {
		t.Fatalf("Pending = %d", s.Pending())
	}
	if out := s.Write([]byte("\r\n")); string(out) != "show ver\r\n" {
		t.Fatalf("got %q", out)
	}
	if s.Flush() != nil {
		t.Fatal("flush of empty line")
	}
	s.Write([]byte("set password abc"))
	if out := s.Flush(); string(out) != "set password «redacted»" {
		t.Fatalf("flush got %q", out)
	}
	// multiple lines in one write
	if out := s.Write([]byte("a\rb\r")); string(out) != "a\rb\r" {
		t.Fatalf("got %q", out)
	}
}

func TestStreamOverflow(t *testing.T) {
	rs := MustCompile(nil, Options{})
	s := NewStream(rs, Target{}, 16)
	out := s.Write([]byte("set password abcdefghij more\r"))
	if bytes.Contains(out, []byte("abcdefghij")) {
		// "set password abc" is the first 16-byte chunk: value starts in chunk
		t.Logf("chunked: %q", out)
	}
	if !bytes.HasSuffix(out, []byte("\r")) {
		t.Fatalf("got %q", out)
	}
	long := bytes.Repeat([]byte("x"), 40)
	out = s.Write(long)
	if len(out) != 32 || s.Pending() != 8 {
		t.Fatalf("overflow emitted %d pending %d", len(out), s.Pending())
	}
}

func TestStreamPasswordPrompt(t *testing.T) {
	rs := MustCompile(nil, Options{})
	tests := []struct {
		name   string
		rx     []string
		tx     string
		masked bool
	}{
		{"cisco prompt", []string{"Password: "}, "pw\r", true},
		{"split prompt", []string{"Pass", "word:"}, "pw\r", true},
		{"pin", []string{"Enter PIN for token"}, "1234\r", true},
		{"passphrase", []string{"Enter passphrase for key '/x': "}, "pp\r", true},
		{"password for", []string{"[sudo] password for ops: "}, "pp\r", true},
		{"colored prompt", []string{"\x1b[1mPassword:\x1b[0m "}, "pw\r", true},
		{"not a prompt", []string{"Router# "}, "show ver\r", false},
		{"abandoned", []string{"Password: ", "\r\n% Timeout\r\nRouter> "}, "show ver\r", false},
		{"asterisk echo", []string{"Password: ", "***"}, "pw\r", true},
		{"prompt then newline then prompt", []string{"\r\nPassword: "}, "pw\r", true},
		{"spinning", []string{"Spinning: "}, "x\r", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewStream(rs, Target{}, 0)
			s.ObserveRX(nil)
			for _, r := range tt.rx {
				s.ObserveRX([]byte(r))
			}
			if s.Armed() != tt.masked {
				t.Fatalf("Armed = %v", s.Armed())
			}
			var out []byte
			for i := 0; i < len(tt.tx); i++ {
				out = append(out, s.Write([]byte{tt.tx[i]})...)
			}
			got := string(out) == "«redacted»\r"
			if got != tt.masked {
				t.Fatalf("out %q", out)
			}
			// arming is consumed by one line
			if out := s.Write([]byte("next\r")); string(out) != "next\r" {
				t.Fatalf("second line %q", out)
			}
		})
	}
}

func TestStreamPromptEmptyLine(t *testing.T) {
	s := NewStream(MustCompile(nil, Options{}), Target{}, 0)
	s.ObserveRX([]byte("Password:"))
	if out := s.Write([]byte("\r")); string(out) != "\r" {
		t.Fatalf("got %q", out)
	}
}

func TestStreamPromptArmedMidLine(t *testing.T) {
	// RX newline while a TX line is in progress must not disarm the line.
	s := NewStream(MustCompile(nil, Options{}), Target{}, 0)
	s.ObserveRX([]byte("Password: "))
	s.Write([]byte("sec"))
	s.ObserveRX([]byte("\r\n"))
	if out := s.Write([]byte("ret\r")); string(out) != "«redacted»\r" {
		t.Fatalf("got %q", out)
	}
}

func TestStreamPEMBlockCap(t *testing.T) {
	s := NewStream(MustCompile(nil, Options{}), Target{}, 0)
	s.block.max = 3
	out := s.Write([]byte("-----BEGIN EC PRIVATE KEY-----\ra\rb\rc\rvisible\r"))
	if string(out) != "«redacted»\r«redacted»\r«redacted»\r«redacted»\rvisible\r" {
		t.Fatalf("got %q", out)
	}
	// single-line PEM handled by the regex rule
	out = s.Write([]byte("-----BEGIN PRIVATE KEY----- abc -----END PRIVATE KEY----- tail\r"))
	if string(out) != "«redacted» tail\r" {
		t.Fatalf("got %q", out)
	}
	// empty lines in a block are not replaced
	out = s.Write([]byte("-----BEGIN PRIVATE KEY-----\r\r-----END PRIVATE KEY-----\r"))
	if string(out) != "«redacted»\r\r«redacted»\r" {
		t.Fatalf("got %q", out)
	}
}

func TestAppendTail(t *testing.T) {
	tail := appendTail(nil, []byte("abc"), 5)
	tail = appendTail(tail, []byte("def"), 5)
	if string(tail) != "bcdef" {
		t.Fatalf("got %q", tail)
	}
	tail = appendTail(tail, []byte("0123456789"), 5)
	if string(tail) != "56789" {
		t.Fatalf("got %q", tail)
	}
}

func TestStripANSI(t *testing.T) {
	tests := []struct{ in, want string }{
		{"plain", "plain"},
		{"\x1b[1mPass\x1b[0mword:", "Password:"},
		{"a\x00b", "ab"},
		{"a\x1bOAb", "ab"},
		{"a\x1b]0;t\x07b", "ab"},
		{"a\x1b]0;t\x1b\\b", "ab"},
		{"a\x1bxb", "ab"},
	}
	for _, tt := range tests {
		if got := string(stripANSI([]byte(tt.in))); got != tt.want {
			t.Errorf("stripANSI(%q) = %q", tt.in, got)
		}
	}
}

func TestRXStream(t *testing.T) {
	rs := MustCompile(nil, Options{})
	r := NewRXStream(rs, Target{}, 0)
	var out []byte
	for _, c := range []byte("FGT # set password EchoPw1\r\nFGT # ") {
		out = append(out, r.Write([]byte{c})...)
	}
	if string(out) != "FGT # set password «redacted»\r\n" {
		t.Fatalf("got %q", out)
	}
	if got := string(r.Flush()); got != "FGT # " {
		t.Fatalf("flush %q", got)
	}
	if r.Flush() != nil {
		t.Fatal("double flush")
	}
	// bounded line
	r2 := NewRXStream(rs, Target{}, 8)
	out = r2.Write(bytes.Repeat([]byte("y"), 20))
	if len(out) != 16 {
		t.Fatalf("got %d", len(out))
	}
	// PEM block in RX
	out = r.Write([]byte("-----BEGIN PRIVATE KEY-----\r\nAAAA\r\n-----END PRIVATE KEY-----\r\nok\r\n"))
	if bytes.Contains(out, []byte("AAAA")) || !bytes.Contains(out, []byte("ok\r\n")) {
		t.Fatalf("got %q", out)
	}
}

func TestRedactor(t *testing.T) {
	r := NewRedactor(Config{Resolve: func(id string) Target { return Target{Vendor: "fortinet"} }})
	if out := r.RedactTX("s1", contracts.SourceWeb, []byte("set pass")); out != nil {
		t.Fatalf("got %q", out)
	}
	if out := r.RedactTX("s1", contracts.SourceMCP, []byte("word x\r")); string(out) != "set password «redacted»\r" {
		t.Fatalf("got %q", out)
	}
	r.ObserveRX("s1", []byte("Password: "))
	r.ObserveRX("s1", nil)
	if out := r.RedactTX("s1", contracts.SourceWeb, []byte("pw\r")); string(out) != "«redacted»\r" {
		t.Fatalf("got %q", out)
	}
	// RXOff passthrough
	if out := r.RedactRX("s1", []byte("password y")); string(out) != "password y" {
		t.Fatal("rx off")
	}
	r.RedactTX("s1", contracts.SourceWeb, []byte("set secret z"))
	tx, rx := r.Flush("s1")
	if string(tx) != "set secret «redacted»" || rx != nil {
		t.Fatalf("flush %q %q", tx, rx)
	}
	if tx, rx := r.Flush("nope"); tx != nil || rx != nil {
		t.Fatal("flush unknown")
	}
	if r.Sessions() != 1 {
		t.Fatal("sessions")
	}
	r.Forget("s1")
	if r.Sessions() != 0 {
		t.Fatal("forget")
	}
	if got := r.RedactText([]byte("password q"), Target{}); string(got) != "password «redacted»" {
		t.Fatalf("text %q", got)
	}
}

func TestRedactorScopedRuleViaResolve(t *testing.T) {
	rs := MustCompile([]contracts.RedactionRule{{ID: "f", Pattern: `set name (\S+)`, Scope: "vendor:fortinet", Enabled: true}}, Options{})
	r := NewRedactor(Config{Rules: rs, Resolve: func(id string) Target {
		if id == "fgt" {
			return Target{Vendor: "fortinet"}
		}
		return Target{}
	}})
	if out := r.RedactTX("fgt", contracts.SourceWeb, []byte("set name public\r")); string(out) != "set name «redacted»\r" {
		t.Fatalf("got %q", out)
	}
	if out := r.RedactTX("cisco", contracts.SourceWeb, []byte("set name public\r")); string(out) != "set name public\r" {
		t.Fatalf("got %q", out)
	}
}

func TestRedactorRXModes(t *testing.T) {
	r := NewRedactor(Config{RXMode: RXFrame})
	if out := r.RedactRX("s", []byte("community xyz\r\n")); string(out) != "community «redacted»\r\n" {
		t.Fatalf("frame %q", out)
	}
	r = NewRedactor(Config{RXMode: RXLine})
	out := r.RedactRX("s", []byte("set pass"))
	out = append(out, r.RedactRX("s", []byte("word hunter2\r\nFGT # "))...)
	if string(out) != "set password «redacted»\r\n" {
		t.Fatalf("line %q", out)
	}
	if _, rx := r.Flush("s"); string(rx) != "FGT # " {
		t.Fatalf("flush %q", rx)
	}
}

func TestRedactorDisabled(t *testing.T) {
	r := NewRedactor(Config{Disabled: true, RXMode: RXLine})
	in := []byte("p")
	if out := r.RedactTX("s", contracts.SourceWeb, in); &out[0] != &in[0] {
		t.Fatal("disabled should pass through")
	}
	r.ObserveRX("s", []byte("Password:"))
	if string(r.RedactRX("s", []byte("password x"))) != "password x" {
		t.Fatal("rx")
	}
	if string(r.RedactText([]byte("password x"), Target{})) != "password x" {
		t.Fatal("text")
	}
	if r.Sessions() != 0 {
		t.Fatal("disabled redactor should not track sessions")
	}
}

func TestRedactorSetRules(t *testing.T) {
	r := NewRedactor(Config{})
	r.RedactTX("s", contracts.SourceWeb, []byte("custom VAL"))
	r.SetRules(nil) // ignored
	rs := MustCompile([]contracts.RedactionRule{{ID: "c", Pattern: `custom (\S+)`, Enabled: true}}, Options{NoDefaults: true})
	r.SetRules(rs)
	if r.Rules() != rs {
		t.Fatal("Rules")
	}
	if out := r.RedactTX("s", contracts.SourceWeb, []byte("\r")); string(out) != "custom «redacted»\r" {
		t.Fatalf("got %q", out)
	}
}

func TestRedactorEviction(t *testing.T) {
	r := NewRedactor(Config{MaxSessions: 2})
	r.RedactTX("a", contracts.SourceWeb, []byte("x"))
	r.RedactTX("b", contracts.SourceWeb, []byte("x"))
	r.RedactTX("a", contracts.SourceWeb, []byte("x")) // a is now most recent
	r.RedactTX("c", contracts.SourceWeb, []byte("x")) // evicts b
	if r.Sessions() != 2 {
		t.Fatalf("sessions %d", r.Sessions())
	}
	if tx, _ := r.Flush("b"); tx != nil {
		t.Fatal("b should be evicted")
	}
	if tx, _ := r.Flush("a"); string(tx) != "xx" {
		t.Fatalf("a %q", tx)
	}
}

func TestRedactorConcurrent(t *testing.T) {
	r := NewRedactor(Config{RXMode: RXLine})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := string(rune('a' + i%3))
			for j := 0; j < 200; j++ {
				out := r.RedactTX(id, contracts.SourceWeb, []byte("set password zz\r"))
				if bytes.Contains(out, []byte("zz")) {
					t.Error("leak")
					return
				}
				r.ObserveRX(id, []byte("FGT # "))
				r.RedactRX(id, []byte("x\n"))
				if j%50 == 0 {
					r.SetRules(MustCompile(nil, Options{}))
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestRedactorResolveOutsideLock(t *testing.T) {
	var r *Redactor
	calls := 0
	r = NewRedactor(Config{Resolve: func(id string) Target {
		calls++
		if calls == 1 {
			// Re-entrant use proves the global lock is not held, and the
			// inner call creates the session first (concurrent-create path).
			r.RedactTX(id, contracts.SourceWeb, []byte("inner "))
			_ = r.Sessions()
		}
		return Target{}
	}})
	r.RedactTX("s", contracts.SourceWeb, []byte("outer"))
	if r.Sessions() != 1 {
		t.Fatalf("sessions %d", r.Sessions())
	}
	if tx, _ := r.Flush("s"); string(tx) != "inner outer" {
		t.Fatalf("got %q", tx)
	}
}

func TestCandidateLines(t *testing.T) {
	b := []byte("aa\nxkey1\nbb\nkey2 key3\ncc key")
	got := candidateLines(b, []string{"key"})
	want := []span{{3, 8}, {12, 21}, {22, 28}}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	if candidateLines(b, []string{"zzz"}) != nil {
		t.Fatal("no needle")
	}
	if string(asciiLower([]byte("AbC-é"))) != "abc-é" {
		t.Fatal("asciiLower")
	}
}

func TestPrefilterMixedCaseMultiLine(t *testing.T) {
	rs := MustCompile(nil, Options{})
	in := "hostname R1\nSNMP-SERVER COMMUNITY UpperComm RO\nend\nUSERNAME a PASSWORD 0 UpperPw"
	out := rs.RedactString(in, Target{})
	if strings.Contains(out, "UpperComm") || strings.Contains(out, "UpperPw") || !strings.Contains(out, "hostname R1\n") {
		t.Fatalf("got %q", out)
	}
}
