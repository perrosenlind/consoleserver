package redact

import (
	"bytes"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func benchConfig() []byte {
	var b bytes.Buffer
	for b.Len() < 64<<10 {
		b.WriteString("interface GigabitEthernet0/1\n description uplink to 192.0.2.1\n ip address 192.0.2.2 255.255.255.0\n")
		b.WriteString("username netops privilege 15 secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0Rx\n")
		b.WriteString("snmp-server community PubC0mm RO\n")
	}
	return b.Bytes()
}

func BenchmarkRedactText64K(b *testing.B) {
	rs := MustCompile(nil, Options{})
	data := benchConfig()
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		rs.Redact(data, Target{})
	}
}

func BenchmarkRedactLineClean(b *testing.B) {
	rs := MustCompile(nil, Options{})
	line := []byte("show interface GigabitEthernet0/1 counters errors")
	b.SetBytes(int64(len(line)))
	b.ReportAllocs()
	for b.Loop() {
		rs.Redact(line, Target{})
	}
}

// Keystroke path: regexes run only at the terminator, so per-key cost is a
// buffer append.
func BenchmarkStreamKeystroke(b *testing.B) {
	rs := MustCompile(nil, Options{})
	s := NewStream(rs, Target{}, 0)
	line := []byte("set password Hunter2Pw!\r")
	b.ReportAllocs()
	b.SetBytes(int64(len(line)))
	for b.Loop() {
		for i := range line {
			s.Write(line[i : i+1])
		}
	}
}

func BenchmarkRedactorObserveRX(b *testing.B) {
	r := NewRedactor(Config{})
	rx := []byte("Building configuration...\r\nCurrent configuration : 4096 bytes\r\nRouter# ")
	r.RedactTX("s", contracts.SourceWeb, []byte("x"))
	b.SetBytes(int64(len(rx)))
	b.ReportAllocs()
	for b.Loop() {
		r.ObserveRX("s", rx)
	}
}
