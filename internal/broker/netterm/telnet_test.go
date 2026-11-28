package netterm

import (
	"bytes"
	"context"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

func TestParseTarget(t *testing.T) {
	cases := []struct {
		kind   contracts.SessionKind
		in     string
		host   string
		port   int
		user   string
		hasErr bool
	}{
		{contracts.KindSSH, "192.0.2.1", "192.0.2.1", 22, "", false},
		{contracts.KindTelnet, "192.0.2.1", "192.0.2.1", 23, "", false},
		{contracts.KindSSH, "admin@192.0.2.1:2222", "192.0.2.1", 2222, "admin", false},
		{contracts.KindSSH, "a@b@sw1.example", "sw1.example", 22, "a@b", false},
		{contracts.KindSSH, "[2001:db8::1]:2200", "2001:db8::1", 2200, "", false},
		{contracts.KindSSH, "ops@[2001:db8::1]", "2001:db8::1", 22, "ops", false},
		{contracts.KindSSH, "2001:db8::1", "2001:db8::1", 22, "", false},
		{contracts.KindTelnet, " sw1:2323 ", "sw1", 2323, "", false},
		{contracts.KindSSH, "@host", "", 0, "", true},
		{contracts.KindSSH, "", "", 0, "", true},
		{contracts.KindSSH, "host:0", "", 0, "", true},
		{contracts.KindSSH, "host:99999", "", 0, "", true},
		{contracts.KindSSH, "host:abc", "", 0, "", true},
		{contracts.KindSSH, "[::1", "", 0, "", true},
		{contracts.KindSSH, "[::1]:x", "", 0, "", true},
		{contracts.KindSSH, ":22", "", 0, "", true},
		{contracts.KindSSH, "a b", "", 0, "", true},
		{contracts.KindSerial, "x", "", 0, "", true},
	}
	for _, c := range cases {
		p, err := ParseTarget(c.kind, c.in)
		if c.hasErr {
			if err == nil {
				t.Errorf("%q: expected error, got %+v", c.in, p)
			}
			continue
		}
		if err != nil || p.Host != c.host || p.Port != c.port || p.Username != c.user {
			t.Errorf("%q: got %+v %v", c.in, p, err)
		}
	}
}

func TestProfileHelpers(t *testing.T) {
	if a, err := (Profile{Host: "h"}).address(contracts.KindTelnet); err != nil || a != "h:23" {
		t.Fatal(a, err)
	}
	if _, err := (Profile{Host: "h"}).address(contracts.KindShell); err == nil {
		t.Fatal("want kind error")
	}
	if (Profile{}).timeout() != DefaultConnectTimeout || (Profile{ConnectTimeout: time.Second}).timeout() != time.Second {
		t.Fatal("timeout")
	}
	if (Profile{Term: "vt100"}).term() != "vt100" {
		t.Fatal("term")
	}
	for in, ok := range map[string]bool{"": true, "192.0.2.5": true, "[2001:db8::5]": true, "192.0.2.5:0": true, "bogus": false} {
		_, err := localTCPAddr(in)
		if (err == nil) != ok {
			t.Errorf("local %q: %v", in, err)
		}
	}
}

func TestParser(t *testing.T) {
	type res struct {
		data string
		cmds []tcmd
	}
	cases := []struct {
		name   string
		chunks []string
		strip  bool
		want   res
	}{
		{"plain", []string{"hello"}, false, res{"hello", nil}},
		{"iac iac", []string{"a\xff\xffb"}, false, res{"a\xffb", nil}},
		{"split iac", []string{"a\xff", "\xffb"}, false, res{"a\xffb", nil}},
		{"negotiation", []string{"\xff\xfd\x1f", "x\xff\xfb", "\x01"}, false, res{"x", []tcmd{{verb: tDO, opt: optNAWS}, {verb: tWILL, opt: optEcho}}}},
		{"sb with escaped iac", []string{"\xff\xfa\x18\x01\xff\xff\x02\xff\xf0z"}, false, res{"z", []tcmd{{verb: tSB, opt: optTTYPE, sub: []byte{1, 0xff, 2}}}}},
		{"split sb", []string{"\xff\xfa", "\x18", "\x01\xff", "\xf0"}, false, res{"", []tcmd{{verb: tSB, opt: optTTYPE, sub: []byte{1}}}}},
		{"bad sb end", []string{"\xff\xfa\x18\x01\xff\x01after"}, false, res{"after", nil}},
		{"simple cmd", []string{"\xff\xf1ok"}, false, res{"ok", []tcmd{{verb: 241}}}},
		{"cr nul strip", []string{"a\r\x00b\r", "\x00c\r\n"}, true, res{"a\rb\rc\r\n", nil}},
		{"cr nul keep", []string{"a\r\x00"}, false, res{"a\r\x00", nil}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := tparser{stripCR: c.strip}
			var got res
			var data []byte
			for _, ch := range c.chunks {
				data = p.feed([]byte(ch), data, func(cm tcmd) { got.cmds = append(got.cmds, cm) })
			}
			got.data = string(data)
			if got.data != c.want.data || !reflect.DeepEqual(got.cmds, c.want.cmds) {
				t.Fatalf("got %q %+v want %q %+v", got.data, got.cmds, c.want.data, c.want.cmds)
			}
		})
	}
	// Subnegotiation payload is bounded.
	p := tparser{}
	in := append([]byte{tIAC, tSB, optTTYPE}, bytes.Repeat([]byte{'a'}, maxSub+100)...)
	in = append(in, tIAC, tIAC, tIAC, tSE)
	var sub []byte
	p.feed(in, nil, func(c tcmd) { sub = c.sub })
	if len(sub) != maxSub {
		t.Fatalf("sub len %d", len(sub))
	}
	if got := escapeIAC(nil, []byte{1, 0xff, 2}); !bytes.Equal(got, []byte{1, 0xff, 0xff, 2}) {
		t.Fatal("escape")
	}
}

// telnetServer accepts one connection, sends script, and records what the
// client sends.
type telnetServer struct {
	ln   net.Listener
	mu   sync.Mutex
	got  []byte
	conn net.Conn
}

func startTelnet(t *testing.T, script []byte) *telnetServer {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &telnetServer{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conn = c
		s.mu.Unlock()
		c.Write(script)
		buf := make([]byte, 1024)
		for {
			n, err := c.Read(buf)
			s.mu.Lock()
			s.got = append(s.got, buf[:n]...)
			s.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return s
}

func (s *telnetServer) has(b []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Contains(s.got, b)
}

func (s *telnetServer) count(b []byte) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Count(s.got, b)
}

func (s *telnetServer) send(b []byte) {
	s.mu.Lock()
	c := s.conn
	s.mu.Unlock()
	c.Write(b)
}

func (s *telnetServer) closeConn() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conn.Close()
}

func TestTelnetSession(t *testing.T) {
	script := []byte{
		tIAC, tDO, optNAWS, // accepts our pending WILL NAWS -> NAWS SB, no re-WILL
		tIAC, tWILL, optEcho, // accepts our pending DO ECHO
		tIAC, tDO, optTTYPE,
		tIAC, tSB, optTTYPE, ttypeSEND, tIAC, tSE,
		tIAC, tDO, 99, // unknown -> WONT 99
		tIAC, tWILL, 98, // unknown -> DONT 98
		tIAC, tWILL, optBinary, // not pending -> DO BINARY
		tIAC, tDO, optBinary, // not pending -> WILL BINARY
	}
	script = append(script, []byte("login: \xff\xff!")...)
	srv := startTelnet(t, script)
	p, _ := ParseTarget(contracts.KindTelnet, srv.ln.Addr().String())
	ctx := context.Background()
	tn, err := DialTelnet(ctx, TelnetOptions{Profile: p, Cols: 255, Rows: 50})
	if err != nil {
		t.Fatal(err)
	}
	sink := &tsink{}
	done := make(chan error, 1)
	go func() { done <- tn.Run(ctx, sink) }()

	eventually(t, "data", func() bool { return sink.String() == "login: \xff!" })
	expect := [][]byte{
		{tIAC, tWILL, optNAWS, tIAC, tWILL, optTTYPE, tIAC, tDO, optSGA, tIAC, tDO, optEcho},
		{tIAC, tSB, optNAWS, 0, 0xff, 0xff, 0, 50, tIAC, tSE}, // cols 255 escaped
		append(append([]byte{tIAC, tSB, optTTYPE, ttypeIS}, "XTERM-256COLOR"...), tIAC, tSE),
		{tIAC, tWONT, 99},
		{tIAC, tDONT, 98},
		{tIAC, tDO, optBinary},
		{tIAC, tWILL, optBinary},
	}
	for _, e := range expect {
		eventually(t, "reply "+strings.TrimSpace(string(e)), func() bool { return srv.has(e) })
	}
	if srv.count([]byte{tIAC, tWILL, optNAWS}) != 1 || srv.count([]byte{tIAC, tDO, optEcho}) != 1 {
		t.Fatal("negotiation replied without state change")
	}
	// Re-sending an already-agreed option must not produce a reply.
	srv.send([]byte{tIAC, tDO, optNAWS, tIAC, tWILL, optEcho})
	time.Sleep(50 * time.Millisecond)
	if srv.count([]byte{tIAC, tWILL, optNAWS}) != 1 || srv.count([]byte{tIAC, tDO, optEcho}) != 1 {
		t.Fatal("loop on repeated negotiation")
	}

	// Binary negotiated for our side: CR is sent as-is; IAC escaped.
	if err := tn.Write(ctx, []byte("a\xffb\r")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "tx escaped", func() bool { return srv.has([]byte("a\xff\xffb\r")) })
	if err := tn.Resize(ctx, 80, 24); err != nil {
		t.Fatal(err)
	}
	eventually(t, "naws resize", func() bool { return srv.has([]byte{tIAC, tSB, optNAWS, 0, 80, 0, 24, tIAC, tSE}) })
	if err := tn.Resize(ctx, 0, 24); err == nil {
		t.Fatal("invalid size")
	}
	if err := tn.SendBreak(ctx, time.Second); err != nil {
		t.Fatal(err)
	}
	eventually(t, "brk", func() bool { return srv.has([]byte{tIAC, tBRK}) })

	// Server disables options: DONT NAWS -> WONT NAWS; WONT ECHO -> DONT ECHO; WONT BINARY.
	srv.send([]byte{tIAC, tDONT, optNAWS, tIAC, tWONT, optEcho, tIAC, tWONT, optBinary, tIAC, tDONT, optBinary})
	eventually(t, "disable replies", func() bool {
		return srv.has([]byte{tIAC, tWONT, optNAWS}) && srv.has([]byte{tIAC, tDONT, optEcho})
	})
	// Now NAWS is off: Resize only records.
	if err := tn.Resize(ctx, 100, 30); err != nil {
		t.Fatal(err)
	}
	// Our binary is off: lone CR becomes CR NUL, CRLF unchanged.
	tn.Write(ctx, []byte("x\ry\r\n"))
	eventually(t, "cr nul", func() bool { return srv.has([]byte("x\r\x00y\r\n")) })
	// Remote close → Run returns nil.
	srv.closeConn()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testutil.Timeout(t)):
		t.Fatal("Run did not return")
	}
	tn.Close(ctx)
	if err := tn.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tn.Write(ctx, []byte("x")); err == nil {
		t.Fatal("write after close")
	}
	if err := tn.SendBreak(ctx, 0); err == nil {
		t.Fatal("break after close")
	}
}

func TestTelnetCancelAndErrors(t *testing.T) {
	srv := startTelnet(t, nil)
	p, _ := ParseTarget(contracts.KindTelnet, srv.ln.Addr().String())
	p.LocalAddr = "127.0.0.1"
	tn, err := DialTelnet(context.Background(), TelnetOptions{Profile: p})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tn.Run(ctx, &tsink{}) }()
	eventually(t, "connected", func() bool { return srv.has([]byte{tIAC, tDO, optEcho}) })
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testutil.Timeout(t)):
		t.Fatal("Run did not return on cancel")
	}
	if _, err := DialTelnet(context.Background(), TelnetOptions{}); err == nil {
		t.Fatal("no host")
	}
	if _, err := DialTelnet(context.Background(), TelnetOptions{Profile: Profile{Host: "127.0.0.1", Port: 1, ConnectTimeout: time.Second}}); err == nil {
		t.Fatal("dial should fail")
	}
	// Dial hook returning a closed conn: negotiation write fails.
	c1, c2 := net.Pipe()
	c1.Close()
	c2.Close()
	hook := func(context.Context, string, string) (net.Conn, error) { return c1, nil }
	if _, err := DialTelnet(context.Background(), TelnetOptions{Profile: Profile{Host: "192.0.2.1"}, Dial: hook}); err == nil {
		t.Fatal("negotiation write should fail")
	}
}

// A connection that errors with something other than EOF yields an error.
type errConn struct{ net.Conn }

func (errConn) Read([]byte) (int, error)         { return 0, net.UnknownNetworkError("boom") }
func (errConn) Write(b []byte) (int, error)      { return len(b), nil }
func (errConn) SetWriteDeadline(time.Time) error { return nil }
func (errConn) Close() error                     { return nil }

func TestTelnetReadError(t *testing.T) {
	hook := func(context.Context, string, string) (net.Conn, error) { return errConn{}, nil }
	tn, err := DialTelnet(context.Background(), TelnetOptions{Profile: Profile{Host: "192.0.2.1"}, Dial: hook})
	if err != nil {
		t.Fatal(err)
	}
	if err := tn.Run(context.Background(), &tsink{}); err == nil {
		t.Fatal("want error")
	}
}
