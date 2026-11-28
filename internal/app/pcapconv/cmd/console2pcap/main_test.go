package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/pcapconv"
)

const fixture = "../../testdata/fortigate_v6_any.txt"

func runCLI(stdin string, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func readPackets(t *testing.T, path string) (int, *pcapconv.Reader) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rd, err := pcapconv.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for {
		if _, err := rd.Next(); err != nil {
			break
		}
		n++
	}
	return n, rd
}

func TestRunConversions(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		args   []string
		ng     bool
		lt     pcapconv.LinkType
		nano   bool
		stderr string
	}{
		{[]string{"-out", filepath.Join(dir, "a.pcapng")}, true, 0, false, "interfaces=port1,ssl.root"},
		{[]string{"-out", filepath.Join(dir, "a.pcap")}, false, pcapconv.LinkTypeEthernet, false, "synthesized=1"},
		{[]string{"-out", filepath.Join(dir, "b.pcap"), "-linktype", "sll", "-format", "pcap-ns"}, false, pcapconv.LinkTypeLinuxSLL, true, "synthesized=2"},
		{[]string{"-out", filepath.Join(dir, "c.pcap"), "-parser", "fortigate.sniffer", "-tz", "Europe/Stockholm", "-base", "2024-05-01T00:00:00Z", "-iface", "x", "-keep-truncated"}, false, pcapconv.LinkTypeEthernet, false, "parser=fortigate.sniffer"},
	}
	for _, c := range cases {
		code, _, stderr := runCLI("", append([]string{"-in", fixture}, c.args...)...)
		if code != 0 || !strings.Contains(stderr, c.stderr) || !strings.Contains(stderr, "packets=2") {
			t.Fatalf("%v: code %d stderr %s", c.args, code, stderr)
		}
		n, rd := readPackets(t, c.args[1])
		if n != 2 || rd.IsPCAPNG() != c.ng || (!c.ng && (rd.LinkType() != c.lt || rd.Nanosecond() != c.nano)) {
			t.Errorf("%v: n=%d ng=%v lt=%v", c.args, n, rd.IsPCAPNG(), rd.LinkType())
		}
	}
}

func TestRunStdio(t *testing.T) {
	b, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	code, out, stderr := runCLI(string(b), "-out", "-", "-format", "pcapng")
	if code != 0 || len(out) < 100 {
		t.Fatalf("code %d stderr %s", code, stderr)
	}
	rd, err := pcapconv.NewReader(strings.NewReader(out))
	if err != nil || !rd.IsPCAPNG() {
		t.Fatal(err)
	}
}

func TestRunErrors(t *testing.T) {
	dir := t.TempDir()
	noData := filepath.Join(dir, "none.txt")
	os.WriteFile(noData, []byte("hello\nworld\n"), 0o600)
	cases := []struct {
		name string
		args []string
		code int
		msg  string
	}{
		{"bad flag", []string{"-nope"}, 2, "flag provided but not defined"},
		{"no out", []string{"-in", fixture}, 2, "-out is required"},
		{"bad format", []string{"-in", fixture, "-out", "x", "-format", "erf"}, 1, "unknown format"},
		{"bad linktype", []string{"-in", fixture, "-out", "x", "-linktype", "fddi"}, 1, "unknown link type"},
		{"bad tz", []string{"-in", fixture, "-out", "x", "-tz", "Nowhere/Land"}, 1, "unknown time zone"},
		{"bad base", []string{"-in", fixture, "-out", "x", "-base", "yesterday"}, 1, "cannot parse"},
		{"missing input", []string{"-in", filepath.Join(dir, "missing.txt"), "-out", "x"}, 1, "no such file"},
		{"bad output", []string{"-in", fixture, "-out", filepath.Join(dir, "no", "such", "dir.pcap")}, 1, "no such file"},
		{"no parser", []string{"-in", noData, "-out", filepath.Join(dir, "none.pcap")}, 1, "no parser"},
		{"header only", []string{"-in", "../../testdata/fortigate_v4_hdrs.txt", "-out", filepath.Join(dir, "h.pcap")}, 1, "no_data=3"},
	}
	for _, c := range cases {
		code, _, stderr := runCLI("", c.args...)
		if code != c.code || !strings.Contains(stderr, c.msg) {
			t.Errorf("%s: code %d stderr %q", c.name, code, stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "none.pcap")); !os.IsNotExist(err) {
		t.Error("output for undetectable input should be removed")
	}
}

func TestRunList(t *testing.T) {
	code, out, _ := runCLI("", "-list")
	if code != 0 || !strings.Contains(out, "fortigate.sniffer") || !strings.Contains(out, "cisco.iosxe.epc") || !strings.Contains(out, "tcpdump.hex") {
		t.Fatalf("code %d out %s", code, out)
	}
}
