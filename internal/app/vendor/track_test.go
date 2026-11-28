package vendor

import (
	"strings"
	"testing"
)

func TestGenericPromptHostname(t *testing.T) {
	for _, tc := range []struct {
		in   string
		host string
		ok   bool
	}{
		{"DC-FW01 # ", "DC-FW01", true},
		{"DC-FW01 (global) # ", "DC-FW01", true},
		{"SW-LAB-A(config-if)#", "SW-LAB-A", true},
		{"SW-LAB-A>", "SW-LAB-A", true},
		{"host.example $", "host.example", true},
		{"DC-FW01 # get system status", "", false},
		{"", "", false},
		{"# comment", "", false},
		{"--More--", "", false},
		{strings.Repeat("a", 200) + "#", "", false},
	} {
		h, ok := GenericPromptHostname(tc.in)
		if h != tc.host || ok != tc.ok {
			t.Errorf("%q: got %q,%v want %q,%v", tc.in, h, ok, tc.host, tc.ok)
		}
	}
}

func TestMatchPromptsAndHostname(t *testing.T) {
	r, err := Load(Options{})
	if err != nil {
		t.Fatal(err)
	}
	ms := r.MatchPrompts("DC-FW02 # ")
	var forti *PromptMatch
	for i := range ms {
		if ms[i].Vendor == "fortinet" {
			forti = &ms[i]
		}
	}
	if forti == nil || forti.Hostname != "DC-FW02" {
		t.Fatalf("fortinet match missing: %+v", ms)
	}
	if r.MatchPrompts("") != nil || r.MatchPrompts(strings.Repeat("x", 600)) != nil {
		t.Fatal("empty/oversized line must not match")
	}
	if h, ok := r.PromptHostname("fortinet", "DC-FW02 (global) # "); !ok || h != "DC-FW02" {
		t.Fatalf("vendor prompt: %q %v", h, ok)
	}
	// Typing after the prompt is fine for vendor rules.
	if h, ok := r.PromptHostname("fortinet", "DC-FW02 # get sys"); !ok || h != "DC-FW02" {
		t.Fatalf("typed: %q %v", h, ok)
	}
	// Unknown vendor falls back to the generic shape.
	if h, ok := r.PromptHostname("", "EDGE-1#"); !ok || h != "EDGE-1" {
		t.Fatalf("generic: %q %v", h, ok)
	}
	if _, ok := r.PromptHostname("fortinet", "Loading..."); ok {
		t.Fatal("non prompt matched")
	}
	// Platform attribution: the EXOS prompt rule names its platform.
	found := false
	for _, m := range r.MatchPrompts("X460-LAB-A.1 # ") {
		if m.Vendor == "extreme" && m.Platform == "exos" && m.Hostname == "X460-LAB-A" {
			found = true
		}
	}
	if !found {
		t.Fatal("exos prompt not attributed")
	}
}

func TestPromptTracker(t *testing.T) {
	tr := NewPromptTracker()
	tr.Write([]byte("\x1b[1mhello\x1b[0m\r\nDC-FW01 # "))
	tail, lines, boot := tr.Snapshot()
	if tail != "DC-FW01 # " || lines != 1 || boot {
		t.Fatalf("got %q %d %v", tail, lines, boot)
	}
	tr.Write([]byte("x\b\ttab\r\n\r\nU-Boot 2020.01\r\nDC-FW01 # "))
	tail, lines, boot = tr.Snapshot()
	if tail != "DC-FW01 # " || lines != 3 || !boot {
		t.Fatalf("got %q %d %v", tail, lines, boot)
	}
	if _, _, boot = tr.Snapshot(); boot {
		t.Fatal("boot flag must clear after Snapshot")
	}
	// A very long line is neither a prompt nor a boot line.
	tr.Write([]byte(strings.Repeat("a", 1000)))
	if tail, _, _ = tr.Snapshot(); tail != "" {
		t.Fatalf("overflow tail %q", tail)
	}
	tr.Write([]byte("booting\r\nok # "))
	tail, lines2, boot := tr.Snapshot()
	if tail != "ok # " || lines2 != lines || boot {
		t.Fatalf("after overflow: %q %d %v", tail, lines2, boot)
	}
	// Control bytes are dropped, Reset clears everything.
	tr.Write([]byte("\x01\x02rommon\r\n"))
	tr.Reset()
	if tail, _, boot = tr.Snapshot(); tail != "" || boot {
		t.Fatalf("reset: %q %v", tail, boot)
	}
}
