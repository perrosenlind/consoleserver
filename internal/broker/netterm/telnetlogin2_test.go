package netterm

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

// scriptedServer sends prompts on demand and records what it received.
type scriptedServer struct {
	ln   net.Listener
	mu   sync.Mutex
	conn net.Conn
	got  []byte
}

func newScriptedServer(t *testing.T) *scriptedServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &scriptedServer{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conn = c
		s.mu.Unlock()
		b := make([]byte, 256)
		for {
			n, err := c.Read(b)
			s.mu.Lock()
			s.got = append(s.got, b[:n]...)
			s.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return s
}

func (s *scriptedServer) send(t *testing.T, p string) {
	t.Helper()
	testutil.Eventually(t, "server connected", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.conn != nil })
	s.mu.Lock()
	c := s.conn
	s.mu.Unlock()
	c.Write([]byte(p))
}

func (s *scriptedServer) received() string { s.mu.Lock(); defer s.mu.Unlock(); return string(s.got) }

func dialLogin(t *testing.T, s *scriptedServer, l *TelnetLogin) (*Telnet, *evSink) {
	t.Helper()
	p, _ := ParseTarget(contracts.KindTelnet, s.ln.Addr().String())
	tn, err := DialTelnet(context.Background(), TelnetOptions{Profile: p, Login: l})
	if err != nil {
		t.Fatal(err)
	}
	sink := &evSink{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tn.Run(ctx, sink) }()
	t.Cleanup(func() { cancel(); <-done; tn.Close(context.Background()) })
	return tn, sink
}

// quiet waits a little and asserts the server did not receive needle.
func notReceived(t *testing.T, s *scriptedServer, needle string) {
	t.Helper()
	time.Sleep(100 * time.Millisecond)
	if strings.Contains(s.received(), needle) {
		t.Fatalf("credential %q sent: %q", needle, s.received())
	}
}

// Regression: the user starts typing before any login prompt (device needs
// no login) and reaches another system whose prompt appears later: this
// session's credentials must not be typed there. A bare wake-up CR does
// not disarm the script.
func TestTelnetLoginDisarmedByUserInput(t *testing.T) {
	s := newScriptedServer(t)
	tn, sink := dialLogin(t, s, &TelnetLogin{Username: "admin", Password: []byte("pw-CANARY")})
	if err := tn.Write(context.Background(), []byte("\r")); err != nil { // wake-up only
		t.Fatal(err)
	}
	if tn.login == nil {
		t.Fatal("a bare CR must not disarm the login script")
	}
	if err := tn.Write(context.Background(), []byte("telnet 192.0.2.9\r")); err != nil {
		t.Fatal(err)
	}
	s.send(t, "\r\nUsername: ")
	s.send(t, "Password: ")
	notReceived(t, s, "admin\r")
	notReceived(t, s, "pw-CANARY")
	if len(sink.stages()) != 0 {
		t.Fatal(sink.stages())
	}
}

// After a successful login the user runs `enable`; its Password: prompt is
// neither answered nor reported as a login failure.
func TestTelnetLoginEndsWhenUserDrives(t *testing.T) {
	s := newScriptedServer(t)
	tn, sink := dialLogin(t, s, &TelnetLogin{Username: "admin", Password: []byte("pw-CANARY")})
	s.send(t, "login: ")
	testutil.Eventually(t, "username", func() bool { return strings.Contains(s.received(), "admin\r") })
	s.send(t, "Password: ")
	testutil.Eventually(t, "password", func() bool { return strings.Contains(s.received(), "pw-CANARY\r") })
	s.send(t, "\r\nrouter>")
	time.Sleep(50 * time.Millisecond)
	if err := tn.Write(context.Background(), []byte("enable\r")); err != nil {
		t.Fatal(err)
	}
	s.send(t, "\r\nPassword: ")
	time.Sleep(100 * time.Millisecond)
	if n := strings.Count(s.received(), "pw-CANARY"); n != 1 {
		t.Fatalf("password sent %d times", n)
	}
	for _, st := range sink.stages() {
		if st == LoginFailed {
			t.Fatal("enable prompt reported as login failure")
		}
	}
}
