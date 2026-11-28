package pcapconv

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type fakeParser struct {
	id    string
	score float64
}

func (f fakeParser) ID() string                                      { return f.id }
func (f fakeParser) Vendor() string                                  { return "fake" }
func (f fakeParser) Detect([]byte) float64                           { return f.score }
func (f fakeParser) Parse(io.Reader, Writer, Options) (Stats, error) { return Stats{}, nil }

func TestRegistry(t *testing.T) {
	r := NewRegistry()
	if err := r.Register(nil); err == nil {
		t.Fatal("nil parser")
	}
	if err := r.Register(fakeParser{}); err == nil {
		t.Fatal("empty id")
	}
	if err := r.Register(fakeParser{id: "b", score: 0.5}); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(fakeParser{id: "b"}); !errors.Is(err, ErrDuplicateParser) {
		t.Fatalf("dup: %v", err)
	}
	r.Register(fakeParser{id: "a", score: 0.9})
	r.Register(fakeParser{id: "c", score: 0.1})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.Detect(nil)
			r.Get("a")
		}()
	}
	wg.Wait()
	ps := r.Parsers()
	if len(ps) != 3 || ps[0].ID() != "a" || ps[2].ID() != "c" {
		t.Fatalf("order %v", ps)
	}
	p, score, err := r.Detect(nil)
	if err != nil || p.ID() != "a" || score != 0.9 {
		t.Fatalf("%v %v %v", p, score, err)
	}
	if _, ok := r.Get("zzz"); ok {
		t.Fatal("get missing")
	}
	if !r.Unregister("a") || r.Unregister("a") {
		t.Fatal("unregister")
	}
	r.Unregister("b")
	if _, _, err := r.Detect(nil); !errors.Is(err, ErrNoParser) {
		t.Fatalf("below threshold: %v", err)
	}
	// plugin registration into Default
	if err := Register(fakeParser{id: "test.plugin"}); err != nil {
		t.Fatal(err)
	}
	defer Default.Unregister("test.plugin")
	if _, ok := Default.Get("test.plugin"); !ok {
		t.Fatal("plugin missing")
	}
}

func TestConvert(t *testing.T) {
	in := renderFG(knownPackets(), fgStyle{ts: 'a', iface: true, hex: true})
	for _, f := range []Format{FormatPCAPNG, FormatPCAP, FormatPCAPNano} {
		for _, lt := range []LinkType{0, LinkTypeRaw, LinkTypeLinuxSLL} {
			var out bytes.Buffer
			st, p, err := Convert(strings.NewReader(in), &out, Config{Format: f, LinkType: lt})
			if err != nil || p.ID() != "fortigate.sniffer" {
				t.Fatalf("%v %v", p, err)
			}
			rd, err := NewReader(&out)
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			for {
				_, err := rd.Next()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				n++
			}
			wantN := len(knownPackets())
			wantSkip := 0
			if f != FormatPCAPNG && lt == LinkTypeRaw {
				wantN, wantSkip = wantN-1, 1 // ARP is not representable as RAW
			}
			if n != wantN || st.Packets != wantN || st.SkipReasons[SkipUnconvertible] != wantSkip {
				t.Errorf("format %d lt %v: read %d, stats %+v", f, lt, n, st)
			}
			if f != FormatPCAPNG && st.Synthesized == 0 {
				t.Errorf("format %d lt %v: no conversions counted", f, lt)
			}
		}
	}
	if _, _, err := Convert(strings.NewReader(in), io.Discard, Config{ParserID: "nope"}); err == nil {
		t.Fatal("unknown parser")
	}
	if _, _, err := Convert(strings.NewReader(in), io.Discard, Config{ParserID: "tcpdump.hex", Registry: Default}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Convert(strings.NewReader("nothing"), io.Discard, Config{}); !errors.Is(err, ErrNoParser) {
		t.Fatal(err)
	}
	if _, _, err := Convert(errReader{}, io.Discard, Config{}); err != errBoom {
		t.Fatal(err)
	}
	if _, _, err := Convert(strings.NewReader(in), io.Discard, Config{Format: 9}); err == nil {
		t.Fatal("bad format")
	}
	if _, _, err := Convert(strings.NewReader(in), io.Discard, Config{Format: FormatPCAP, LinkType: 77}); err == nil {
		t.Fatal("bad link type")
	}
}

// TestExternalTools verifies output with tshark and tcpdump when installed.
func TestExternalTools(t *testing.T) {
	tshark, terr := exec.LookPath("tshark")
	tcpdump, derr := exec.LookPath("tcpdump")
	if terr != nil && derr != nil {
		t.Skip("neither tshark nor tcpdump installed")
	}
	dir := t.TempDir()
	in := renderFG(knownPackets(), fgStyle{ts: 'a', iface: true, hex: true})
	write := func(name string, f Format, lt LinkType) string {
		path := filepath.Join(dir, name)
		fh, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := Convert(strings.NewReader(in), fh, Config{Format: f, LinkType: lt}); err != nil {
			t.Fatal(err)
		}
		fh.Close()
		return path
	}
	ng := write("a.pcapng", FormatPCAPNG, 0)
	classic := write("a.pcap", FormatPCAP, LinkTypeEthernet)
	nano := write("a-ns.pcap", FormatPCAPNano, LinkTypeLinuxSLL)
	if terr == nil {
		out, err := exec.Command(tshark, "-r", ng, "-T", "fields", "-E", "separator=,",
			"-e", "frame.interface_name", "-e", "frame.len", "-e", "frame.p2p_dir", "-e", "ip.src", "-e", "ipv6.src", "-e", "arp.src.proto_ipv4").CombinedOutput()
		if err != nil {
			t.Fatalf("tshark: %v\n%s", err, out)
		}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(lines) != len(knownPackets()) {
			t.Fatalf("tshark lines:\n%s", out)
		}
		for i, p := range knownPackets() {
			f := strings.Split(lines[i], ",")
			if f[0] != p.iface {
				t.Errorf("tshark pkt %d iface %q want %q", i, f[0], p.iface)
			}
			if f[1] != itoa(len(p.data)) {
				t.Errorf("tshark pkt %d len %s want %d", i, f[1], len(p.data))
			}
			if !strings.Contains(lines[i], "192.0.2.") && !strings.Contains(lines[i], "198.51.100.") && !strings.Contains(lines[i], "2001:db8::") {
				t.Errorf("tshark pkt %d: no addresses decoded: %s", i, lines[i])
			}
		}
		for _, file := range []string{classic, nano} {
			out, err := exec.Command(tshark, "-r", file, "-T", "fields", "-e", "frame.time_epoch", "-e", "ip.src").CombinedOutput()
			if err != nil || len(strings.Split(strings.TrimSpace(string(out)), "\n")) != len(knownPackets()) {
				t.Fatalf("tshark %s: %v\n%s", file, err, out)
			}
			if !strings.HasPrefix(string(out), "1714557600.123456") {
				t.Errorf("tshark %s timestamps: %s", file, out)
			}
		}
		// pcapng direction flags
		out, _ = exec.Command(tshark, "-r", ng, "-T", "fields", "-e", "frame.packet_flags_direction").CombinedOutput()
		flags := strings.Fields(string(out))
		for i, p := range knownPackets() {
			if i >= len(flags) || flags[i] != "0x0000000"+itoa(int(p.dir)) {
				t.Errorf("tshark pkt %d direction flags %v want %v", i, flags, p.dir)
				break
			}
		}
	}
	if derr == nil {
		// Round trip through real tcpdump text: pcap -> tcpdump -XX -> parser.
		cmd := exec.Command(tcpdump, "-r", classic, "-n", "-XX", "-tttt")
		cmd.Env = append(os.Environ(), "TZ=UTC")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("tcpdump: %v", err)
		}
		w := &memWriter{}
		st, err := Tcpdump{}.Parse(bytes.NewReader(out), w, Options{})
		if err != nil || st.Skipped != 0 || len(w.pkts) != len(knownPackets()) {
			t.Fatalf("tcpdump text reparse: %v %+v\n%s", err, st, out)
		}
		for i, p := range knownPackets() {
			if !bytes.HasSuffix(w.pkts[i].Data, p.data) && !bytes.Equal(w.pkts[i].Data, p.data) {
				t.Errorf("pkt %d mismatch after tcpdump round trip", i)
			}
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}
