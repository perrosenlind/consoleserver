package vendor

import (
	"strings"
	"testing"
)

func TestCaptureProcedureLookup(t *testing.T) {
	r := acmeRegistry(t)
	if cp, ok := r.CaptureProcedure("acme", "rx"); !ok || cp.ID != "rx" {
		t.Fatalf("rx: %+v", cp)
	}
	if cp, ok := r.CaptureProcedure("acme", "sw"); !ok || cp.ID != "default" {
		t.Fatalf("sw falls back to default: %+v", cp)
	}
	if cp, ok := r.CaptureProcedure("acme", ""); !ok || cp.ID != "default" {
		t.Fatalf("empty platform: %+v", cp)
	}
	if _, ok := r.CaptureProcedure("nope", ""); ok {
		t.Fatal("unknown vendor")
	}
	// No vendor default: platform-specific procedures only.
	p := &Profile{ID: "x", Capture: CaptureSpec{Procedures: []CaptureProcedure{{ID: "only", Platforms: []string{"a"}}}}}
	r2 := &Registry{profiles: map[string]*Profile{"x": p}}
	if _, ok := r2.CaptureProcedure("x", "b"); ok {
		t.Fatal("unexpected fallback")
	}
	if cp, ok := r2.CaptureProcedure("x", ""); !ok || cp.ID != "only" {
		t.Fatal("first procedure for empty platform")
	}
	if _, ok := (&Registry{profiles: map[string]*Profile{"y": {ID: "y"}}}).CaptureProcedure("y", ""); ok {
		t.Fatal("no procedures")
	}
}

func TestExtract(t *testing.T) {
	r := acmeRegistry(t)
	cp, _ := r.CaptureProcedure("acme", "rx")
	raw := "edge-1$ show config\r\n" +
		"! begin\r\n" +
		"hostname edge-1\r\n" +
		"--More--\r        \rinterface eth0   \r\n" +
		"--More--\r\n" +
		" ip address 192.0.2.1/24\x1b[K\r\n" +
		"! end\r\n" +
		"edge-1$ "
	want := "hostname edge-1\ninterface eth0\n ip address 192.0.2.1/24\n"
	if got := cp.Extract(raw); got != want {
		t.Fatalf("Extract:\n%q\nwant\n%q", got, want)
	}
	cp.IncludeMarkers = true
	if got := cp.Extract(raw); !strings.HasPrefix(got, "! begin\n") || !strings.HasSuffix(got, "! end\n") {
		t.Fatalf("include markers: %q", got)
	}
	if got := cp.Extract("no markers here\n"); got != "" {
		t.Fatalf("missing start marker: %q", got)
	}
	cp.IncludeMarkers = false
	if got := cp.Extract("! begin\n! end\n"); got != "" {
		t.Fatalf("empty config: %q", got)
	}
}

func TestExtractNoMarkersAndLazyCompile(t *testing.T) {
	cp := CaptureProcedure{Strip: []string{`^prompt#`}}
	if got := cp.Extract("prompt# show\nline1\nline2\nprompt#"); got != "line1\nline2\n" {
		t.Fatalf("got %q", got)
	}
	bad := CaptureProcedure{StartMarker: "("}
	if bad.Extract("x") != "" {
		t.Fatal("bad marker must yield empty output")
	}
	// End marker before start marker.
	cp = CaptureProcedure{StartMarker: "^start", EndMarker: "^end"}
	if got := cp.Extract("end\nstart\nbody\n"); got != "body\n" {
		t.Fatalf("got %q", got)
	}
}

func TestCleanTerminal(t *testing.T) {
	cases := map[string]string{
		"abc\r\ndef":          "abc\ndef",
		"abc\rX":              "Xbc",
		"abcd\b\bXY":          "abXY",
		"\bab":                "ab",
		"a\tb":                "a b",
		"a\x1b[1;31mb\x1b[0m": "ab",
		"a\x07\x00b":          "ab",
		"é":                   "é",
	}
	for in, want := range cases {
		if got := cleanTerminal(in); got != want {
			t.Errorf("cleanTerminal(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCaptureCompileErrors(t *testing.T) {
	cp := CaptureProcedure{
		Prompt: "(", StartMarker: "(", EndMarker: "(", Strip: []string{"("},
		Deploy: Deploy{ConfigPrompt: "(", ErrorPatterns: []string{"("}, VerifyPrompts: []string{"("}, Confirm: map[string]string{"(": "y"}},
	}
	err := cp.compile()
	if err == nil {
		t.Fatal("expected error")
	}
	for _, w := range []string{"prompt", "start_marker", "end_marker", "strip", "config_prompt", "error_patterns", "verify_prompts", "confirm"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("error lacks %s: %v", w, err)
		}
	}
}
