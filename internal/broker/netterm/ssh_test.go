package netterm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

// ---- test sink ----

type tsink struct {
	mu     sync.Mutex
	rx     []byte
	states []contracts.SessionState
}

func (s *tsink) RX(_ int64, d []byte)         { s.mu.Lock(); s.rx = append(s.rx, d...); s.mu.Unlock() }
func (s *tsink) Event(contracts.SessionEvent) {}
func (s *tsink) State(st contracts.SessionState) {
	s.mu.Lock()
	s.states = append(s.states, st)
	s.mu.Unlock()
}
func (s *tsink) String() string { s.mu.Lock(); defer s.mu.Unlock(); return string(s.rx) }

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(testutil.Timeout(t))
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

// ---- in-process SSH server ----

type sshServer struct {
	ln       net.Listener
	hostKey  ssh.Signer
	userKey  ssh.PublicKey
	mu       sync.Mutex
	term     string
	size     [2]uint32 // cols, rows from pty-req
	winch    [][2]uint32
	breaks   []uint32
	input    []byte
	refuseBr bool
}

func newSigner(t *testing.T) (ssh.Signer, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, priv
}

func startSSH(t *testing.T, userKey ssh.PublicKey) *sshServer {
	t.Helper()
	hk, _ := newSigner(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &sshServer{ln: ln, hostKey: hk, userKey: userKey}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *sshServer) addr() string { return s.ln.Addr().String() }

func (s *sshServer) serve(c net.Conn) {
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(m ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if m.User() == "admin" && string(pw) == "secret" {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
		PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if s.userKey != nil && bytes.Equal(k.Marshal(), s.userKey.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
	}
	cfg.AddHostKey(s.hostKey)
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		c.Close()
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go s.session(ch, creqs)
	}
}

func (s *sshServer) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	for r := range reqs {
		switch r.Type {
		case "pty-req":
			var p struct {
				Term          string
				Cols, Rows    uint32
				Width, Height uint32
				Modes         string
			}
			ssh.Unmarshal(r.Payload, &p)
			s.mu.Lock()
			s.term, s.size = p.Term, [2]uint32{p.Cols, p.Rows}
			s.mu.Unlock()
			r.Reply(true, nil)
		case "shell":
			r.Reply(true, nil)
			ch.Write([]byte("welcome\r\n"))
			ch.Stderr().Write([]byte("motd\r\n"))
			go func() {
				buf := make([]byte, 1024)
				for {
					n, err := ch.Read(buf)
					if err != nil {
						return
					}
					s.mu.Lock()
					s.input = append(s.input, buf[:n]...)
					s.mu.Unlock()
					ch.Write(append([]byte("echo:"), bytes.ToUpper(buf[:n])...))
					if bytes.Contains(buf[:n], []byte("exit")) {
						ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
						ch.Close()
						return
					}
				}
			}()
		case "window-change":
			var w struct{ Cols, Rows, W, H uint32 }
			ssh.Unmarshal(r.Payload, &w)
			s.mu.Lock()
			s.winch = append(s.winch, [2]uint32{w.Cols, w.Rows})
			s.mu.Unlock()
		case "break":
			var b struct{ Ms uint32 }
			ssh.Unmarshal(r.Payload, &b)
			s.mu.Lock()
			s.breaks = append(s.breaks, b.Ms)
			refuse := s.refuseBr
			s.mu.Unlock()
			r.Reply(!refuse, nil)
		default:
			r.Reply(false, nil)
		}
	}
}

type staticCreds Credentials

func (c staticCreds) Credentials(context.Context, contracts.SessionKind, string, Profile) (Credentials, error) {
	return Credentials(c), nil
}

type errCreds struct{}

func (errCreds) Credentials(context.Context, contracts.SessionKind, string, Profile) (Credentials, error) {
	return Credentials{}, contracts.Errf(contracts.ErrNotFound, "no secret")
}

func profileFor(t *testing.T, addr string) Profile {
	p, err := ParseTarget(contracts.KindSSH, addr)
	if err != nil {
		t.Fatal(err)
	}
	p.ConnectTimeout = 3 * time.Second
	return p
}

func tofu(t *testing.T) (*TOFU, string) {
	path := filepath.Join(t.TempDir(), "ssh", "known_hosts")
	h, err := NewTOFU(path)
	if err != nil {
		t.Fatal(err)
	}
	return h, path
}

func TestSSHPasswordSession(t *testing.T) {
	srv := startSSH(t, nil)
	hk, path := tofu(t)
	ctx := context.Background()
	s, err := DialSSH(ctx, SSHOptions{Profile: profileFor(t, srv.addr()), Target: "p1",
		Creds: staticCreds{Username: "admin", Password: []byte("secret")}, HostKeys: hk, Cols: 132, Rows: 43})
	if err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	if srv.term != DefaultTerm || srv.size != [2]uint32{132, 43} {
		t.Fatalf("pty-req %q %v", srv.term, srv.size)
	}
	srv.mu.Unlock()
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 || fi.Size() == 0 {
		t.Fatalf("known_hosts not written: %v %v", fi, err)
	}
	if di, _ := os.Stat(filepath.Dir(path)); di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", di.Mode())
	}
	sink := &tsink{}
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, sink) }()
	eventually(t, "banner", func() bool {
		return strings.Contains(sink.String(), "welcome") && strings.Contains(sink.String(), "motd")
	})
	if err := s.Write(ctx, []byte("show ver\r")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "echo", func() bool { return strings.Contains(sink.String(), "echo:SHOW VER") })
	if err := s.Resize(ctx, 200, 50); err != nil {
		t.Fatal(err)
	}
	if err := s.Resize(ctx, 0, 1); err == nil {
		t.Fatal("invalid size accepted")
	}
	if err := s.SendBreak(ctx, 300*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	srv.refuseBr = true
	srv.mu.Unlock()
	if err := s.SendBreak(ctx, time.Second); err == nil {
		t.Fatal("refused break should error")
	}
	eventually(t, "winch+break", func() bool {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return len(srv.winch) == 1 && srv.winch[0] == [2]uint32{200, 50} && len(srv.breaks) == 2 && srv.breaks[0] == 300
	})
	// Remote close → Run returns nil.
	s.Write(ctx, []byte("exit\r"))
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("remote close: %v", err)
		}
	case <-time.After(testutil.Timeout(t)):
		t.Fatal("Run did not return on remote close")
	}
	if sink.states[0] != contracts.SessionActive {
		t.Fatal("no active state")
	}
	s.Close(ctx)
	if err := s.Close(ctx); err != nil {
		t.Fatal("close not idempotent")
	}
	if err := s.Write(ctx, []byte("x")); err == nil {
		t.Fatal("write after close")
	}
	if err := s.SendBreak(ctx, time.Second); err == nil {
		t.Fatal("break after close")
	}

	// Second connection: host now known, accepted by TOFU.
	s2, err := DialSSH(ctx, SSHOptions{Profile: profileFor(t, "admin@"+srv.addr()),
		Creds: staticCreds{Password: []byte("secret")}, HostKeys: hk})
	if err != nil {
		t.Fatal(err)
	}
	// ctx cancel → Run returns nil.
	c2, cancel := context.WithCancel(ctx)
	done2 := make(chan error, 1)
	go func() { done2 <- s2.Run(c2, &tsink{}) }()
	cancel()
	select {
	case err := <-done2:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testutil.Timeout(t)):
		t.Fatal("Run did not return on cancel")
	}
}

func TestSSHKeyAuth(t *testing.T) {
	_, priv := newSigner(t)
	signer, _ := ssh.NewSignerFromKey(priv)
	srv := startSSH(t, signer.PublicKey())
	hk, _ := tofu(t)
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(blk)
	ctx := context.Background()
	s, err := DialSSH(ctx, SSHOptions{Profile: profileFor(t, srv.addr()),
		Creds: staticCreds{Username: "ops", PrivateKey: keyPEM}, HostKeys: hk})
	if err != nil {
		t.Fatal(err)
	}
	s.Close(ctx)

	// Encrypted key with passphrase.
	eblk, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("pp"))
	if err != nil {
		t.Fatal(err)
	}
	s, err = DialSSH(ctx, SSHOptions{Profile: profileFor(t, srv.addr()),
		Creds: staticCreds{Username: "ops", PrivateKey: pem.EncodeToMemory(eblk), Passphrase: []byte("pp")}, HostKeys: hk})
	if err != nil {
		t.Fatal(err)
	}
	s.Close(ctx)

	// Garbage key: error that does not leak key material.
	_, err = DialSSH(ctx, SSHOptions{Profile: profileFor(t, srv.addr()),
		Creds: staticCreds{Username: "ops", PrivateKey: []byte("SECRETKEYDATA")}, HostKeys: hk})
	if err == nil || strings.Contains(err.Error(), "SECRETKEYDATA") {
		t.Fatalf("bad key err: %v", err)
	}
}

func TestSSHErrors(t *testing.T) {
	srv := startSSH(t, nil)
	hk, _ := tofu(t)
	ctx := context.Background()
	p := profileFor(t, srv.addr())
	cases := []struct {
		name string
		o    SSHOptions
		code contracts.ErrorCode
	}{
		{"no host key policy", SSHOptions{Profile: p}, contracts.ErrInvalid},
		{"no host", SSHOptions{Profile: Profile{}, HostKeys: hk}, contracts.ErrInvalid},
		{"no user", SSHOptions{Profile: p, HostKeys: hk}, contracts.ErrInvalid},
		{"creds error", SSHOptions{Profile: p, HostKeys: hk, Creds: errCreds{}}, contracts.ErrNotFound},
		{"wrong password", SSHOptions{Profile: p, HostKeys: hk, Creds: staticCreds{Username: "admin", Password: []byte("nope")}}, contracts.ErrUnavailable},
		{"dial fails", SSHOptions{Profile: Profile{Host: "127.0.0.1", Port: 1, Username: "x", ConnectTimeout: time.Second}, HostKeys: hk}, contracts.ErrUnavailable},
		{"bad local addr", SSHOptions{Profile: Profile{Host: "127.0.0.1", Port: 1, Username: "x", LocalAddr: "not an addr"}, HostKeys: hk}, contracts.ErrInvalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := DialSSH(ctx, c.o)
			var ce *contracts.Error
			if !errors.As(err, &ce) || ce.Code != c.code {
				t.Fatalf("got %v want %s", err, c.code)
			}
			if strings.Contains(err.Error(), "nope") {
				t.Fatal("password leaked in error")
			}
		})
	}
}

func TestSSHLocalBind(t *testing.T) {
	srv := startSSH(t, nil)
	hk, _ := tofu(t)
	p := profileFor(t, srv.addr())
	p.LocalAddr = "127.0.0.1"
	s, err := DialSSH(context.Background(), SSHOptions{Profile: p, Creds: staticCreds{Username: "admin", Password: []byte("secret")}, HostKeys: hk})
	if err != nil {
		t.Fatal(err)
	}
	s.Close(context.Background())
	p.LocalAddr = "127.0.0.1:0"
	s, err = DialSSH(context.Background(), SSHOptions{Profile: p, Creds: staticCreds{Username: "admin", Password: []byte("secret")}, HostKeys: hk})
	if err != nil {
		t.Fatal(err)
	}
	s.Close(context.Background())
}

func TestHostKeyPolicies(t *testing.T) {
	a := startSSH(t, nil)
	b := startSSH(t, nil) // different host key
	hk, path := tofu(t)
	ctx := context.Background()
	// Route a fixed profile address to server A, then B (same name, new key).
	route := func(target string) DialFunc {
		return func(ctx context.Context, n, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, n, target)
		}
	}
	prof := Profile{Host: "192.0.2.10", Username: "admin", ConnectTimeout: 3 * time.Second}
	creds := staticCreds{Password: []byte("secret")}
	s, err := DialSSH(ctx, SSHOptions{Profile: prof, Creds: creds, HostKeys: hk, Dial: route(a.addr())})
	if err != nil {
		t.Fatal(err)
	}
	s.Close(ctx)
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "192.0.2.10") {
		t.Fatalf("known_hosts: %s", data)
	}
	// Changed key → rejected with KeyMismatchError (conflict).
	_, err = DialSSH(ctx, SSHOptions{Profile: prof, Creds: creds, HostKeys: hk, Dial: route(b.addr())})
	var km *KeyMismatchError
	if !errors.As(err, &km) {
		t.Fatalf("want mismatch, got %v", err)
	}
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrConflict {
		t.Fatalf("mismatch should map to conflict: %v", err)
	}
	// Reloaded TOFU from disk still knows A.
	hk2, _ := NewTOFU(path)
	if s, err = DialSSH(ctx, SSHOptions{Profile: prof, Creds: creds, HostKeys: hk2, Dial: route(a.addr())}); err != nil {
		t.Fatal(err)
	}
	s.Close(ctx)

	// Strict: known host OK, unknown rejected, mismatch rejected.
	st, err := NewStrict(path)
	if err != nil {
		t.Fatal(err)
	}
	if s, err = DialSSH(ctx, SSHOptions{Profile: prof, Creds: creds, HostKeys: st, Dial: route(a.addr())}); err != nil {
		t.Fatal(err)
	}
	s.Close(ctx)
	if _, err = DialSSH(ctx, SSHOptions{Profile: prof, Creds: creds, HostKeys: st, Dial: route(b.addr())}); !errors.As(err, &km) {
		t.Fatalf("strict mismatch: %v", err)
	}
	empty, _ := NewStrict(filepath.Join(t.TempDir(), "kh"))
	if _, err = DialSSH(ctx, SSHOptions{Profile: prof, Creds: creds, HostKeys: empty, Dial: route(a.addr())}); err == nil || !strings.Contains(err.Error(), "unknown host key") {
		t.Fatalf("strict unknown: %v", err)
	}
	if km.Error() == "" {
		t.Fatal("empty message")
	}

	// Unusable paths.
	file := filepath.Join(t.TempDir(), "f")
	os.WriteFile(file, nil, 0o600)
	if _, err := NewTOFU(filepath.Join(file, "kh")); err == nil {
		t.Fatal("tofu under a file")
	}
	if _, err := NewStrict(filepath.Join(file, "kh")); err == nil {
		t.Fatal("strict under a file")
	}
	bad := filepath.Join(t.TempDir(), "bad")
	os.WriteFile(bad, []byte("garbage line without key\n"), 0o600)
	if _, err := NewTOFU(bad); err == nil {
		t.Fatal("tofu parse")
	}
	if _, err := NewStrict(bad); err == nil {
		t.Fatal("strict parse")
	}
}

func TestSSHCancelledDial(t *testing.T) {
	// A server that accepts TCP but never speaks SSH: ctx cancel aborts the handshake.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	hk, _ := tofu(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := DialSSH(ctx, SSHOptions{Profile: Profile{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Username: "x"}, HostKeys: hk})
	if err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("err=%v elapsed=%v", err, time.Since(start))
	}
}
