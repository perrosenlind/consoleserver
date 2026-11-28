package netterm

import (
	"bytes"
	"context"
	"net"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

func TestLoginStateMachine(t *testing.T) {
	now := time.Unix(1000, 0)
	type step struct {
		rx    string
		send  string
		stage string
	}
	cases := []struct {
		name  string
		login TelnetLogin
		steps []step
		done  bool
	}{
		{"user and password", TelnetLogin{Username: "admin", Password: []byte("s3cret")}, []step{
			{"banner\r\nrouter login: ", "admin\r", LoginUsernameSent},
			{"admin\r\n", "", ""},
			{"Password: ", "s3cret\r", LoginPasswordSent},
			{"\r\nrouter> ", "", ""},
		}, false},
		{"failure message", TelnetLogin{Username: "admin", Password: []byte("x")}, []step{
			{"Username: ", "admin\r", LoginUsernameSent},
			{"Password:", "x\r", LoginPasswordSent},
			{"\r\n% Login invalid\r\n", "", LoginFailed},
			{"Username: ", "", ""}, // never retried
		}, true},
		{"prompt again after password", TelnetLogin{Username: "admin", Password: []byte("x")}, []step{
			{"login: ", "admin\r", LoginUsernameSent},
			{"Password: ", "x\r", LoginPasswordSent},
			{"\r\nlogin: ", "", LoginFailed},
		}, true},
		{"password only", TelnetLogin{Password: []byte("pin")}, []step{
			{"Enter passcode: ", "pin\r", LoginPasswordSent},
		}, false},
		{"login prompt without username", TelnetLogin{Password: []byte("pin")}, []step{
			{"login: ", "", ""},
			{"Password: ", "", ""}, // script ended: the user types
		}, true},
		{"repeated login before password", TelnetLogin{Username: "u", Password: []byte("p")}, []step{
			{"login: ", "u\r", LoginUsernameSent},
			{"\r\nlogin: ", "", LoginFailed},
		}, true},
		{"username only, password prompt", TelnetLogin{Username: "u"}, []step{
			{"login: ", "u\r", LoginUsernameSent},
			{"Password: ", "", ""},
		}, true},
		{"custom prompts", TelnetLogin{Username: "u", Password: []byte("p"), LoginPrompt: regexp.MustCompile(`Who\?$`), PasswordPrompt: regexp.MustCompile(`Key\?$`)}, []step{
			{"login: ", "", ""},
			{"Who?", "u\r", LoginUsernameSent},
			{"Key?", "p\r", LoginPasswordSent},
		}, false},
	}
	for _, c := range cases {
		st := newLoginState(&c.login, now)
		for i, s := range c.steps {
			send, stage := st.feed([]byte(s.rx), now)
			if string(send) != s.send || stage != s.stage {
				t.Errorf("%s step %d: send %q stage %q, want %q %q", c.name, i, send, stage, s.send, s.stage)
			}
		}
		if st.done != c.done {
			t.Errorf("%s: done=%v", c.name, st.done)
		}
		if st.passSent && len(st.pass) != 0 {
			t.Errorf("%s: password not zeroed after sending", c.name)
		}
	}
	if newLoginState(nil, now) != nil || newLoginState(&TelnetLogin{}, now) != nil {
		t.Fatal("no credentials: no script")
	}
	// Timeout before login, and silent end after a successful password.
	st := newLoginState(&TelnetLogin{Username: "u", Timeout: time.Second}, now)
	if _, stage := st.feed([]byte("banner"), now.Add(2*time.Second)); stage != LoginTimeout || !st.done {
		t.Fatal("timeout", stage)
	}
	st = newLoginState(&TelnetLogin{Password: []byte("p")}, now)
	st.feed([]byte("Password: "), now)
	if _, stage := st.feed([]byte("ok"), now.Add(DefaultLoginTimeout+time.Second)); stage != "" || !st.done {
		t.Fatal("post-success timeout must be silent", stage)
	}
	// The tail stays bounded.
	st = newLoginState(&TelnetLogin{Username: "u"}, now)
	st.feed(bytes.Repeat([]byte("x"), 3*loginTail), now)
	if len(st.tail) > loginTail {
		t.Fatal("tail bound", len(st.tail))
	}
	if _, _, _, err := CompileLoginPrompts("(", "", ""); err == nil {
		t.Fatal("bad regex")
	}
	if _, _, _, err := CompileLoginPrompts("", "(", ""); err == nil {
		t.Fatal("bad regex")
	}
	for _, s := range []string{LoginUsernameSent, LoginPasswordSent, LoginFailed, LoginTimeout} {
		if ev := loginEvent(s); ev.Type != contracts.EvLogin || ev.Message == "" || ev.Data["stage"] != s {
			t.Fatal(ev)
		}
	}
}

type evSink struct {
	mu  sync.Mutex
	rx  []byte
	evs []contracts.SessionEvent
}

func (s *evSink) RX(_ int64, d []byte) { s.mu.Lock(); s.rx = append(s.rx, d...); s.mu.Unlock() }
func (s *evSink) Event(e contracts.SessionEvent) {
	s.mu.Lock()
	s.evs = append(s.evs, e)
	s.mu.Unlock()
}
func (s *evSink) State(contracts.SessionState) {}
func (s *evSink) stages() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, e := range s.evs {
		if e.Type == contracts.EvLogin {
			out = append(out, e.Data["stage"].(string))
		}
	}
	return out
}

// A device-like telnet server: login prompt, then password prompt, then a
// CLI prompt once the expected credentials arrived.
func TestTelnetScriptedLogin(t *testing.T) {
	const pw = "pa55-CANARY"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	var got []byte
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Write([]byte("\r\nUser Access Verification\r\n\r\nUsername: "))
		buf := make([]byte, 256)
		stage := 0
		for {
			n, err := c.Read(buf)
			mu.Lock()
			got = append(got, buf[:n]...)
			all := string(got)
			mu.Unlock()
			if stage == 0 && strings.Contains(all, "admin\r") {
				stage = 1
				c.Write([]byte("admin\r\nPassword: ")) // echo of the username only
			}
			if stage == 1 && strings.Contains(all, pw+"\r") {
				stage = 2
				c.Write([]byte("\r\nrouter>"))
			}
			if err != nil {
				return
			}
		}
	}()
	p, _ := ParseTarget(contracts.KindTelnet, ln.Addr().String())
	password := []byte(pw)
	tn, err := DialTelnet(context.Background(), TelnetOptions{Profile: p, Login: &TelnetLogin{Username: "admin", Password: password}})
	if err != nil {
		t.Fatal(err)
	}
	sink := &evSink{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tn.Run(ctx, sink) }()
	testutil.Eventually(t, "logged in", func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		return bytes.Contains(sink.rx, []byte("router>"))
	})
	if s := sink.stages(); strings.Join(s, ",") != LoginUsernameSent+","+LoginPasswordSent {
		t.Fatalf("stages %v", s)
	}
	sink.mu.Lock()
	leaked := bytes.Contains(sink.rx, []byte(pw))
	for _, e := range sink.evs {
		if strings.Contains(e.Message, pw) {
			leaked = true
		}
	}
	sink.mu.Unlock()
	if leaked {
		t.Fatal("password visible in RX or events")
	}
	cancel()
	testutil.Recv(t, "run end", done)
	tn.Close(context.Background())
	if string(password) != pw {
		t.Fatal("the caller's slice is owned by the caller (zeroed by the session on close)")
	}
}

// Close zeroes the script's copy of the password even if it was never sent.
func TestTelnetLoginZeroOnClose(t *testing.T) {
	srv := startTelnet(t, []byte("banner"))
	p, _ := ParseTarget(contracts.KindTelnet, srv.ln.Addr().String())
	tn, err := DialTelnet(context.Background(), TelnetOptions{Profile: p, Login: &TelnetLogin{Username: "u", Password: []byte("secret")}})
	if err != nil {
		t.Fatal(err)
	}
	st := tn.login
	tn.Close(context.Background())
	if st.pass != nil || !st.done || tn.login != nil {
		t.Fatal("not zeroed")
	}
}
