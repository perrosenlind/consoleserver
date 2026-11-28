package brokerd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/perrosenlind/consoleserver/internal/broker/netterm"
	"github.com/perrosenlind/consoleserver/internal/broker/store"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

func TestNetDialResolveAndLogKey(t *testing.T) {
	ctx := context.Background()
	d := openDB(t, t.TempDir())
	repo, _ := d.Docs(db.TableSSHProfiles)
	prof, err := repo.Create(ctx, "core-sw", ProfileBody{Host: "192.0.2.10", Port: 2222, Username: "admin", Term: "vt100",
		ConnectTimeout: contracts.Duration(3 * time.Second)}, true)
	if err != nil {
		t.Fatal(err)
	}
	off, _ := repo.Create(ctx, "off", ProfileBody{Host: "192.0.2.11"}, false)
	bad, _ := repo.Create(ctx, "bad", []int{1}, true)
	nd := &netDialer{db: d, log: slog.New(slog.DiscardHandler)}

	for _, target := range []string{prof.ID, "core-sw"} {
		r, err := nd.resolve(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSSH, Target: target})
		if err != nil || r.profileID != prof.ID || r.profile.Host != "192.0.2.10" || r.profile.Port != 2222 || r.profile.Term != "vt100" || r.profile.ConnectTimeout != 3*time.Second {
			t.Fatalf("%+v %v", r, err)
		}
	}
	if _, err := nd.resolve(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSSH, Target: off.ID}); err == nil {
		t.Fatal("disabled profile")
	}
	if _, err := nd.resolve(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSSH, Target: bad.ID}); err == nil {
		t.Fatal("bad body")
	}
	// Ad-hoc target and explicit connection.
	r, err := nd.resolve(ctx, contracts.OpenSessionRequest{Kind: contracts.KindTelnet, Target: "198.51.100.7:2323"})
	if err != nil || r.profileID != "" || r.profile.Port != 2323 {
		t.Fatalf("%+v %v", r, err)
	}
	r, err = nd.resolve(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSSH, Target: prof.ID,
		Connection:  &contracts.ConnectionTarget{Host: "198.51.100.8", Port: 22, Options: map[string]string{"term": "xterm"}, HostKeys: []string{"x"}},
		Credentials: &contracts.SessionCredentials{Username: "ops"}})
	if err != nil || r.profile.Host != "198.51.100.8" || r.profile.Username != "ops" || r.profileID != prof.ID || len(r.pinned) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := nd.resolve(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSSH, Connection: &contracts.ConnectionTarget{}}); err == nil {
		t.Fatal("connection without host")
	}

	if k := nd.LogKey(contracts.OpenSessionRequest{Kind: contracts.KindSSH, Target: "core-sw"}); k != "ssh-"+prof.ID {
		t.Fatal(k)
	}
	k1 := nd.LogKey(contracts.OpenSessionRequest{Kind: contracts.KindSSH, Target: "admin@192.0.2.20"})
	k2 := nd.LogKey(contracts.OpenSessionRequest{Kind: contracts.KindSSH, Target: "192.0.2.20:22"})
	if !strings.HasPrefix(k1, "adhoc-ssh-") || len(k1) != len("adhoc-ssh-")+12 || k1 != k2 {
		t.Fatal(k1, k2)
	}
	if nd.LogKey(contracts.OpenSessionRequest{Kind: contracts.KindSSH, Target: "bad host"}) != "" {
		t.Fatal("invalid target")
	}
	if (&netDialer{}).table(contracts.KindTelnet) != db.TableTelnetProfiles {
		t.Fatal("table")
	}
	if _, ok, err := (&netDialer{}).lookup(ctx, contracts.KindSSH, "x"); ok || err != nil {
		t.Fatal("no db")
	}
}

func TestNetDialConnections(t *testing.T) {
	ctx := context.Background()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	nd := &netDialer{log: slog.New(slog.DiscardHandler)}
	ep, err := nd.Dial(ctx, contracts.OpenSessionRequest{Kind: contracts.KindTelnet, Target: ln.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	_ = ep.Close(ctx)
	// SSH to a non-SSH server fails cleanly; bad pinned keys are refused.
	if _, err := nd.Dial(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSSH, Target: "u@" + ln.Addr().String(),
		Credentials: &contracts.SessionCredentials{Password: []byte("pw")}}); err == nil {
		t.Fatal("ssh to telnet port")
	}
	if _, err := nd.Dial(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSSH,
		Connection: &contracts.ConnectionTarget{Host: "127.0.0.1", Port: 1, HostKeys: []string{"garbage"}}}); err == nil {
		t.Fatal("bad pinned key")
	}
	if _, err := nd.Dial(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSSH, Target: ""}); err == nil {
		t.Fatal("empty target")
	}
}

func TestPinnedAndCreds(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sk, _ := ssh.NewPublicKey(pub)
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewPublicKey(pub2)
	p, err := pinnedKeys([]string{string(ssh.MarshalAuthorizedKey(sk))})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Check("h:22", nil, sk); err != nil {
		t.Fatal(err)
	}
	if err := p.Check("h:22", nil, other); err == nil {
		t.Fatal("unpinned key accepted")
	}
	c, _ := requestCreds{}.Credentials(context.Background(), contracts.KindSSH, "", netProfileZero)
	if c.Username != "" {
		t.Fatal(c)
	}
	c, _ = requestCreds{&contracts.SessionCredentials{Username: "u", Password: []byte("p")}}.Credentials(context.Background(), contracts.KindSSH, "", netProfileZero)
	if c.Username != "u" || string(c.Password) != "p" {
		t.Fatal(c)
	}
}

func TestEventSinkAndSOLSpecs(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	mem := store.NewMemory()
	s := &eventSink{ch: make(chan contracts.Event, 1), st: mem, log: slog.New(slog.DiscardHandler)}
	s.Emit(contracts.Event{Category: "risk", Type: "tx.blocked"})
	s.Emit(contracts.Event{Category: "risk", Type: "tx.blocked"}) // full: dropped
	if s.dropped != 1 {
		t.Fatal(s.dropped)
	}
	done := make(chan struct{})
	go func() { s.run(ctx); close(done) }()
	eventually(t, "stored", func() bool { return len(mem.Events("risk")) == 1 })
	cancel()
	<-done

	d := openDB(t, t.TempDir())
	off := false
	_ = d.Settings().Set(context.Background(), SOLSettingKey, []SOLSpec{
		{Adapter: "B", Protocol: "rfc2217", Address: "127.0.0.1:7001"},
		{Adapter: "C", Protocol: "raw", Address: "127.0.0.1:7003", Enabled: &off},
	})
	got := solSpecs(context.Background(), d, []SOLSpec{{Adapter: "A", Protocol: "raw", Address: "127.0.0.1:7001"},
		{Adapter: "D", Protocol: "raw", Address: "127.0.0.1:7002"}}, slog.New(slog.DiscardHandler))
	if len(got) != 2 || got[0].Adapter != "B" || got[1].Adapter != "D" {
		t.Fatalf("%+v", got)
	}
	_ = d.Settings().Set(context.Background(), SOLSettingKey, "not-a-list")
	if got := solSpecs(context.Background(), d, nil, slog.New(slog.DiscardHandler)); len(got) != 0 {
		t.Fatal(got)
	}
}

var netProfileZero = netterm.Profile{}
