package vendor

import (
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestFingerprintAcme(t *testing.T) {
	r := acmeRegistry(t)
	text := "\x1b[1mWelcome to AcmeRX \x1b[0m\r\n" +
		"AcmeOS version 4.2.1 on RX-100\r\n" +
		"Serial: AC000001\r\n" +
		"HA state: master\r\n" +
		"edge-1$ "
	res := r.Fingerprint(text)
	if res.Vendor != "acme" || res.VendorName != "Acme Networks" || res.Platform != "rx" {
		t.Fatalf("result: %+v", res)
	}
	want := map[string]string{"hostname": "edge-1", "version": "4.2.1", "model": "RX-100", "serial": "AC000001", "ha_role": "primary"}
	for k, v := range want {
		if res.Fields[k].Value != v {
			t.Errorf("%s = %q, want %q", k, res.Fields[k].Value, v)
		}
	}
	// noisy-or of banner 0.7, version 0.9, prompt 0.1
	if res.Confidence < 0.97 || res.Confidence > 1 {
		t.Errorf("confidence %v", res.Confidence)
	}
	if res.Fields["serial"].Confidence != 0.5 || res.Fields["serial"].Rule != "serial" {
		t.Errorf("serial field: %+v", res.Fields["serial"])
	}
	if len(res.Candidates) != 1 || res.Candidates[0].Vendor != "acme" {
		t.Errorf("candidates: %+v", res.Candidates)
	}
}

func TestFingerprintPlatformFromSetAndMap(t *testing.T) {
	r := acmeRegistry(t)
	res := r.Fingerprint("Welcome to AcmeOS now\nthis is an ACMESWITCH\n")
	if res.Platform != "sw" || res.Fields["model"].Value != "ASW-1" {
		t.Fatalf("result: %+v", res)
	}
}

func TestFingerprintNoEvidence(t *testing.T) {
	r := acmeRegistry(t)
	res := r.Fingerprint("nothing to see here\nSerial: X1\n") // serial rule has evidence 0
	if res.Vendor != "" || res.Fields != nil || len(res.Candidates) != 0 {
		t.Fatalf("result: %+v", res)
	}
	if res := r.Fingerprint(""); res.Vendor != "" {
		t.Fatal("empty input")
	}
}

func TestFingerprintFieldPrecedence(t *testing.T) {
	r := acmeRegistry(t)
	// Prompts: the latest prompt wins at equal weight.
	res := r.Fingerprint("AcmeOS version 1 on M\nold-name$ show x\nnew-name$ ")
	if res.Fields["hostname"].Value != "new-name" {
		t.Errorf("hostname = %q", res.Fields["hostname"].Value)
	}
	// Non-prompt rules: the first value wins at equal weight.
	res = r.Fingerprint("AcmeOS version 1 on M\nSerial: FIRST\nSerial: SECOND\n")
	if res.Fields["serial"].Value != "FIRST" {
		t.Errorf("serial = %q", res.Fields["serial"].Value)
	}
}

func TestFingerprintRepeatedRuleCountsOnce(t *testing.T) {
	r := acmeRegistry(t)
	one := r.Fingerprint("x$ a\n")
	many := r.Fingerprint(strings.Repeat("x$ a\n", 50))
	if one.Confidence != many.Confidence || one.Confidence != 0.1 {
		t.Fatalf("one %v many %v", one.Confidence, many.Confidence)
	}
	// Only a prompt (single vendor with two platforms): platform unknown.
	if one.Platform != "" || one.PlatformConfidence != 0 {
		t.Fatalf("platform: %+v", one)
	}
}

func TestFieldValueNormalization(t *testing.T) {
	r := &fpRule{maps: map[string]map[string]string{"ha_role": {"master": "primary"}}}
	if got := r.mapValue("ha_role", ` "MASTER" `); got != "primary" {
		t.Fatalf("map: %q", got)
	}
	long := strings.Repeat("é", maxFieldLen)
	if got := r.mapValue("model", long); len(got) > maxFieldLen || !strings.HasPrefix(long, got) {
		t.Fatalf("truncate: %d", len(got))
	}
}

func TestRequiredLiteral(t *testing.T) {
	cases := []struct {
		pat  string
		lit  string
		fold bool
	}{
		{`^Version: (?P<v>\S+) build`, "Version: ", false},
		{`(?i)^cisco ios`, "cisco ios", true},
		{`abc`, "abc", false},
		{`^(?P<h>[\w-]+)#`, "", false},
		{`a|b`, "", false},
		{`^x(?P<v>longliteral)y`, "longliteral", false},
		{`(`, "", false},
		{`ab\d`, "", false},
	}
	for _, c := range cases {
		lit, fold := requiredLiteral(c.pat)
		if lit != c.lit || fold != c.fold {
			t.Errorf("requiredLiteral(%q) = %q,%v want %q,%v", c.pat, lit, fold, c.lit, c.fold)
		}
	}
}

func TestStreamIncremental(t *testing.T) {
	r := acmeRegistry(t)
	s := r.NewStream(StreamOptions{})
	for _, chunk := range []string{"Welcome to Ac", "meRX \r", "\nAcmeOS ver", "sion 9 on Z\n", "box$ "} {
		if n, err := s.Write([]byte(chunk)); n != len(chunk) || err != nil {
			t.Fatal(n, err)
		}
	}
	res := s.Result()
	if res.Vendor != "acme" || res.Fields["version"].Value != "9" || res.Fields["hostname"].Value != "box" {
		t.Fatalf("result: %+v", res)
	}
	// Tail evaluation must not consume the tail: typing continues the line.
	_, _ = s.Write([]byte("show version\n"))
	if got := s.Result().Fields["hostname"].Value; got != "box" {
		t.Fatalf("hostname after command: %q", got)
	}
	s.Reset()
	if res := s.Result(); res.Vendor != "" {
		t.Fatalf("after reset: %+v", res)
	}
}

func TestStreamControlChars(t *testing.T) {
	r := acmeRegistry(t)
	s := r.NewStream(StreamOptions{})
	// Backspaces fix a typo, tab becomes space, OSC title and CSI are removed, NUL ignored.
	_, _ = s.Write([]byte("\x1b]0;title\x07AcmeOS\tversion 7X\b on Q\x00\x1b[K\n"))
	res := s.Result()
	if res.Fields["version"].Value != "7" || res.Fields["model"].Value != "Q" {
		t.Fatalf("result: %+v", res.Fields)
	}
}

func TestStreamWindowAndBudget(t *testing.T) {
	r := acmeRegistry(t)
	s := r.NewStream(StreamOptions{Window: 16})
	if len(s.line) != 0 || s.window != 16 {
		t.Fatal("window")
	}
	_, _ = s.Write([]byte(strings.Repeat("x", 100)))
	if len(s.line) > 16 {
		t.Fatalf("line buffer %d exceeds window", len(s.line))
	}
	if r.NewStream(StreamOptions{Window: 1 << 30}).window != maxWindow {
		t.Fatal("window not capped")
	}

	b := r.NewStream(StreamOptions{MaxBytes: 10})
	_, _ = b.Write([]byte("0123456789AcmeOS version 1 on M\n"))
	if !b.Exhausted() {
		t.Fatal("budget not exhausted")
	}
	if n, _ := b.Write([]byte("more")); n != 4 {
		t.Fatal("Write must report full length")
	}
	if b.Result().Vendor != "" {
		t.Fatal("evaluated beyond budget")
	}
	if r.NewStream(StreamOptions{}).Exhausted() {
		t.Fatal("fresh stream exhausted")
	}
	if r.NewStream(StreamOptions{MaxBytes: -1}).Exhausted() {
		t.Fatal("unlimited stream exhausted")
	}
}

func TestStreamConcurrent(t *testing.T) {
	r := acmeRegistry(t)
	s := r.NewStream(StreamOptions{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_, _ = s.Write([]byte("AcmeOS version 1 on M\nbox$ "))
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_ = s.Result()
			}
		}()
	}
	wg.Wait()
	if s.Result().Vendor != "acme" {
		t.Fatal("vendor")
	}
}

func TestEscState(t *testing.T) {
	cases := map[string]string{
		"a\x1b[31mb\x1b[0mc":   "abc",
		"a\x1b]0;t\x07b":       "ab",
		"a\x1b]0;t\x1b\\b":     "ab",
		"a\x1bPq\x1bxz\x1b\\b": "ab",
		"a\x1b(Bb":             "ab",
		"a\x1b7b":              "ab",
		"a\x9b1mb":             "ab",
	}
	for in, want := range cases {
		var e escState
		var out []byte
		for i := 0; i < len(in); i++ {
			if e.printable(in[i]) {
				out = append(out, in[i])
			}
		}
		if string(out) != want {
			t.Errorf("%q -> %q, want %q", in, out, want)
		}
	}
	e := escState{state: 9}
	if !e.printable('x') || e.state != 0 {
		t.Fatal("invalid state recovery")
	}
}

func TestProbes(t *testing.T) {
	r := acmeRegistry(t)
	if p := r.Probes("acme", "", false); len(p) != 1 || p[0].Kind != ProbePassive {
		t.Fatalf("passive only: %+v", p)
	}
	if p := r.Probes("acme", "rx", true); len(p) != 2 {
		t.Fatalf("active rx: %+v", p)
	}
	if p := r.Probes("acme", "sw", true); len(p) != 1 {
		t.Fatalf("active sw: %+v", p)
	}
	if p := r.Probes("", "", true); len(p) != 2 {
		t.Fatalf("all: %+v", p)
	}
	if p := r.Probes("nope", "", true); len(p) != 0 {
		t.Fatal("unknown vendor")
	}
}

func TestApplyInventory(t *testing.T) {
	res := FingerprintResult{
		Vendor: "acme", Platform: "rx", Confidence: 0.9, PlatformConfidence: 0.9,
		Fields: map[string]FieldValue{
			"hostname": {Value: "edge-1"}, "model": {Value: "RX-100"}, "serial": {Value: "AC1"},
			"version": {Value: "4.2"}, "ha_role": {Value: "primary"},
		},
	}
	inv := contracts.DeviceInventory{
		Hostname: contracts.InventoryField{Value: "locked-name", Locked: true},
		Model:    contracts.InventoryField{Value: "manual-model", Source: "manual"},
		Serial:   contracts.InventoryField{Value: "AC1", Source: "fingerprint"},
		Version:  contracts.InventoryField{Value: "4.1", Source: "fingerprint"},
	}
	out, changed := ApplyInventory(inv, res, 0.5)
	if out.Hostname.Value != "locked-name" || out.Model.Value != "manual-model" {
		t.Fatal("locked/manual overwritten")
	}
	if out.Vendor.Value != "acme" || out.Vendor.Source != "fingerprint" || out.Version.Value != "4.2" || out.HARole.Value != "primary" || out.Platform.Value != "rx" {
		t.Fatalf("not applied: %+v", out)
	}
	want := []string{"vendor", "platform", "version", "ha_role"}
	if !reflect.DeepEqual(changed, want) {
		t.Fatalf("changed = %v, want %v", changed, want)
	}
	// Below threshold: nothing.
	if _, ch := ApplyInventory(inv, res, 0.95); ch != nil {
		t.Fatal("applied below threshold")
	}
	// Platform below threshold: platform skipped only.
	res.PlatformConfidence = 0.3
	out, _ = ApplyInventory(contracts.DeviceInventory{}, res, 0.5)
	if out.Platform.Value != "" || out.Vendor.Value != "acme" {
		t.Fatalf("platform threshold: %+v", out)
	}
	if _, ch := ApplyInventory(inv, FingerprintResult{}, 0); ch != nil {
		t.Fatal("empty result applied")
	}
}

func TestRound3(t *testing.T) {
	if round3(0.12345) != 0.123 || round3(0.9996) != 1 {
		t.Fatal(round3(0.12345), round3(0.9996))
	}
}

func BenchmarkStream(b *testing.B) {
	r := builtin(b)
	text := []byte(strings.Repeat("Some ordinary log line with 192.0.2.1 and counters 12345\r\n", 20))
	s := r.NewStream(StreamOptions{MaxBytes: -1})
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = s.Write(text)
	}
}
