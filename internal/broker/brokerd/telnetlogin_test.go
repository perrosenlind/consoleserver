package brokerd

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/netterm"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

type loginSink struct {
	mu  sync.Mutex
	evs []string
}

func (s *loginSink) RX(int64, []byte) {}
func (s *loginSink) Event(e contracts.SessionEvent) {
	s.mu.Lock()
	if e.Type == contracts.EvLogin {
		s.evs = append(s.evs, e.Data["stage"].(string))
	}
	s.mu.Unlock()
}
func (s *loginSink) State(contracts.SessionState) {}

// loginServer prompts with custom prompts and records what it receives.
func loginServer(t *testing.T, prompts ...string) (addr string, got func() string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var buf []byte
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		i := 0
		c.Write([]byte(prompts[i]))
		b := make([]byte, 256)
		for {
			n, err := c.Read(b)
			mu.Lock()
			buf = append(buf, b[:n]...)
			lines := strings.Count(string(buf), "\r")
			mu.Unlock()
			if lines > i && i+1 < len(prompts) {
				i++
				c.Write([]byte(prompts[i]))
			}
			if err != nil {
				return
			}
		}
	}()
	return ln.Addr().String(), func() string { mu.Lock(); defer mu.Unlock(); return string(buf) }
}

// Telnet sessions with credentials run the scripted login; prompts come
// from the profile body or Connection.Options.
func TestNetDialTelnetScriptedLogin(t *testing.T) {
	ctx := testutil.Context(t)
	d := openDB(t, t.TempDir())
	addr, got := loginServer(t, "Who are you? ", "Secret? ", "\r\nsw> ")
	host, port, _ := net.SplitHostPort(addr)
	repo, _ := d.Docs(db.TableTelnetProfiles)
	var p int
	for _, c := range port {
		p = p*10 + int(c-'0')
	}
	prof, err := repo.Create(ctx, "lab-sw", ProfileBody{Host: host, Port: p, Username: "fromprofile",
		LoginPrompt: `Who are you\? $`, PasswordPrompt: `Secret\? $`, LoginTimeout: contracts.Duration(time.Minute)}, true)
	if err != nil {
		t.Fatal(err)
	}
	nd := &netDialer{db: d, log: slog.New(slog.DiscardHandler)}
	ep, err := nd.Dial(ctx, contracts.OpenSessionRequest{Kind: contracts.KindTelnet, Target: prof.ID,
		Credentials: &contracts.SessionCredentials{Password: []byte("pw-1")}})
	if err != nil {
		t.Fatal(err)
	}
	sink := &loginSink{}
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- ep.Run(rctx, sink) }()
	testutil.Eventually(t, "credentials sent", func() bool {
		g := got()
		return strings.Contains(g, "fromprofile\r") && strings.Contains(g, "pw-1\r")
	})
	cancel()
	testutil.Recv(t, "run end", done)
	_ = ep.Close(ctx)
	sink.mu.Lock()
	if strings.Join(sink.evs, ",") != netterm.LoginUsernameSent+","+netterm.LoginPasswordSent {
		t.Fatalf("stages %v", sink.evs)
	}
	sink.mu.Unlock()

	// Connection options: custom prompt, bad regex and bad timeout.
	addr2, got2 := loginServer(t, "ID: ", "\r\n> ")
	h2, p2s, _ := net.SplitHostPort(addr2)
	var p2 int
	for _, c := range p2s {
		p2 = p2*10 + int(c-'0')
	}
	conn := &contracts.ConnectionTarget{Host: h2, Port: p2, Options: map[string]string{"login_prompt": `ID: $`, "login_timeout": "10s"}}
	ep2, err := nd.Dial(ctx, contracts.OpenSessionRequest{Kind: contracts.KindTelnet, Target: "adhoc", Connection: conn,
		Credentials: &contracts.SessionCredentials{Username: "ops"}})
	if err != nil {
		t.Fatal(err)
	}
	rctx2, cancel2 := context.WithCancel(ctx)
	done2 := make(chan error, 1)
	go func() { done2 <- ep2.Run(rctx2, &loginSink{}) }()
	testutil.Eventually(t, "username via options", func() bool { return strings.Contains(got2(), "ops\r") })
	cancel2()
	testutil.Recv(t, "run end", done2)
	_ = ep2.Close(ctx)

	bad := &contracts.ConnectionTarget{Host: h2, Port: p2, Options: map[string]string{"password_prompt": "("}}
	if _, err := nd.Dial(ctx, contracts.OpenSessionRequest{Kind: contracts.KindTelnet, Target: "x", Connection: bad,
		Credentials: &contracts.SessionCredentials{Username: "u"}}); err == nil {
		t.Fatal("bad regex accepted")
	}
	badTO := &contracts.ConnectionTarget{Host: h2, Port: p2, Options: map[string]string{"login_timeout": "soon"}}
	if _, err := nd.Dial(ctx, contracts.OpenSessionRequest{Kind: contracts.KindTelnet, Target: "x", Connection: badTO}); err == nil {
		t.Fatal("bad timeout accepted")
	}
}
