package transfer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/files"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
	"golang.org/x/crypto/ssh"
)

type env struct {
	t        *testing.T
	srvRoot  string // server files root
	local    *files.Manager
	localDir string
	sm       *ServiceManager
	client   *Client
	creds    StaticCredentials
	ctx      context.Context
}

func newEnv(t *testing.T) *env {
	t.Helper()
	base := t.TempDir()
	srvRoot := filepath.Join(base, "srv")
	// Server side: a files root with the default categories.
	sfm, err := files.New(files.Config{Root: srvRoot})
	if err != nil {
		t.Fatal(err)
	}
	sfm.Close()
	localDir := filepath.Join(base, "local")
	lm, err := files.New(files.Config{Root: localDir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lm.Close() })
	creds := StaticCredentials{
		"vault:alice": {Username: "alice", Password: "s3cret-pw"},
		"vault:bad":   {Username: "alice", Password: "wrong"},
	}
	sm, err := NewServiceManager(ManagerConfig{FilesRoot: srvRoot, StateDir: filepath.Join(base, "state"), Creds: creds})
	if err != nil {
		t.Fatal(err)
	}
	ctx := testutil.Context(t)
	t.Cleanup(func() { sm.Close(context.Background()) })
	return &env{t: t, srvRoot: srvRoot, local: lm, localDir: localDir, sm: sm, ctx: ctx, creds: creds,
		client: &Client{Creds: creds, Store: FilesStore{M: lm}}}
}

func (e *env) start(cfg ServerConfig) ServiceStatus {
	e.t.Helper()
	st, err := e.sm.Create(e.ctx, cfg, true)
	if err != nil {
		e.t.Fatalf("start %s: %v", cfg.Name, err)
	}
	if st.State != StateRunning || len(st.Listening) == 0 {
		e.t.Fatalf("not running: %+v", st)
	}
	return st
}

func (e *env) srvFile(rel string) string { return filepath.Join(e.srvRoot, filepath.FromSlash(rel)) }

func (e *env) writeSrv(rel string, data []byte) {
	e.t.Helper()
	if err := os.WriteFile(e.srvFile(rel), data, 0o640); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) writeLocal(rel string, data []byte) {
	e.t.Helper()
	if _, err := e.local.Upload(e.ctx, rel, bytes.NewReader(data), files.UploadOptions{Overwrite: true}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) readLocal(rel string) []byte {
	b, _ := os.ReadFile(filepath.Join(e.localDir, filepath.FromSlash(rel)))
	return b
}

func hostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	i := strings.LastIndexByte(addr, ':')
	var p int
	for _, c := range addr[i+1:] {
		p = p*10 + int(c-'0')
	}
	return addr[:i], p
}

func payload(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// tempEntries counts leftover upload temp files, waiting (up to a deadline
// derived from -timeout) for the server to finish aborting: the client may
// see the error first.
func tempEntries(t *testing.T, dir string) int {
	deadline := time.Now().Add(testutil.Timeout(t))
	n := countTemp(dir)
	for n != 0 && time.Now().Before(deadline) {
		time.Sleep(testutil.Poll)
		n = countTemp(dir)
	}
	return n
}

func countTemp(dir string) int {
	ents, _ := os.ReadDir(dir)
	n := 0
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), partPrefix) {
			n++
		}
	}
	return n
}

type roundTrip struct {
	name   string
	server ServerConfig
	proto  Protocol
	req    func(*Request)
}

func TestRoundTrips(t *testing.T) {
	_, alicePub := sshKeyPair(t)
	cases := []roundTrip{
		{name: "tftp", server: ServerConfig{Protocol: SrvTFTP}, proto: ProtoTFTP,
			req: func(r *Request) { r.BlockSize = 1428 }},
		{name: "ftp", server: ServerConfig{Protocol: SrvFTP, Users: []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}}},
			proto: ProtoFTP, req: func(r *Request) { r.CredentialRef = "vault:alice" }},
		{name: "ftps", server: ServerConfig{Protocol: SrvFTPS, Users: []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}}},
			proto: ProtoFTPS, req: func(r *Request) { r.CredentialRef = "vault:alice"; r.TLSInsecureSkipVerify = true }},
		{name: "ftps-implicit", server: ServerConfig{Protocol: SrvFTPSImplicit, Users: []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}}},
			proto: ProtoFTPSImplicit, req: func(r *Request) { r.CredentialRef = "vault:alice"; r.TLSInsecureSkipVerify = true }},
		{name: "sftp", server: ServerConfig{Protocol: SrvSFTP, Users: []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}}},
			proto: ProtoSFTP, req: func(r *Request) { r.CredentialRef = "vault:alice"; r.InsecureIgnoreHostKey = true }},
		{name: "scp", server: ServerConfig{Protocol: SrvSFTP, Users: []ServerUser{{Username: "alice", AuthorizedKeys: []string{alicePub}}}},
			proto: ProtoSCP, req: func(r *Request) { r.CredentialRef = "vault:alicekey"; r.InsecureIgnoreHostKey = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.creds["vault:alicekey"] = Credential{Username: "alice", PrivateKey: aliceKeyPEM}
			cfg := tc.server
			cfg.Name = strings.ReplaceAll(tc.name, "-", "")
			cfg.Bind = []string{"127.0.0.1:0"}
			cfg.Root = "firmware"
			cfg.AllowUpload = true
			cfg.Persistent = true
			st := e.start(cfg)
			host, port := hostPort(t, st.Listening[0])
			if host != "127.0.0.1" {
				t.Fatalf("listening on %s", host)
			}

			data := payload(200_000)
			e.writeSrv("firmware/fw.bin", data)
			base := Request{Protocol: tc.proto, Host: host, Port: port, SourceAddress: "127.0.0.1"}
			tc.req(&base)

			// GET remote -> local.
			get := base
			get.Direction, get.RemotePath, get.LocalPath = Get, "/fw.bin", "firmware/got.bin"
			prog := NewProgress()
			res, err := e.client.Run(e.ctx, get, prog)
			if err != nil {
				t.Fatalf("get: %v", err)
			}
			if !bytes.Equal(e.readLocal("firmware/got.bin"), data) || res.Bytes != int64(len(data)) {
				t.Fatalf("get content mismatch (%d bytes)", res.Bytes)
			}
			if prog.Done() != int64(len(data)) {
				t.Errorf("progress %d", prog.Done())
			}

			// PUT local -> remote.
			up := payload(150_001)
			e.writeLocal("configs/up.bin", up)
			put := base
			put.Direction, put.RemotePath, put.LocalPath = Put, "/uploaded.bin", "configs/up.bin"
			if _, err := e.client.Run(e.ctx, put, nil); err != nil {
				t.Fatalf("put: %v", err)
			}
			got, _ := os.ReadFile(e.srvFile("firmware/uploaded.bin"))
			if !bytes.Equal(got, up) {
				t.Fatalf("put content mismatch: %d bytes", len(got))
			}
			if n := tempEntries(t, e.srvFile("firmware")); n != 0 {
				t.Errorf("%d temp files left", n)
			}

			// Empty file round trip.
			e.writeSrv("firmware/empty.bin", nil)
			get.RemotePath, get.LocalPath = "/empty.bin", "firmware/empty.bin"
			if _, err := e.client.Run(e.ctx, get, nil); err != nil {
				t.Fatalf("get empty: %v", err)
			}

			// Missing remote file.
			get.RemotePath, get.LocalPath = "/missing.bin", "firmware/missing.bin"
			if _, err := e.client.Run(e.ctx, get, nil); err == nil {
				t.Error("missing file: expected error")
			}
			if _, err := os.Stat(filepath.Join(e.localDir, "firmware", "missing.bin")); err == nil {
				t.Error("failed get left a local file")
			}

			// Escape attempt never reaches outside the chroot.
			e.writeSrv("configs/secret.cfg", []byte("secret"))
			get.RemotePath, get.LocalPath = "/../configs/secret.cfg", "firmware/esc.bin"
			if _, err := e.client.Run(e.ctx, get, nil); err == nil {
				t.Error("escape: expected error")
			}

			st, _ = e.sm.Get(cfg.Name)
			if st.Uploads < 1 || st.Downloads < 2 || st.BytesUploaded < int64(len(up)) {
				t.Errorf("stats %+v", st)
			}
		})
	}
}

var aliceKeyPEM []byte

func sshKeyPair(t *testing.T) ([]byte, string) {
	t.Helper()
	if aliceKeyPEM == nil {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		blk, err := ssh.MarshalPrivateKey(priv, "")
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		pem.Encode(&buf, blk)
		aliceKeyPEM = buf.Bytes()
	}
	signer, err := ssh.ParsePrivateKey(aliceKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return aliceKeyPEM, string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
}

func TestUploadPolicyAndQuota(t *testing.T) {
	for _, proto := range []struct {
		srv ServerProtocol
		cli Protocol
	}{{SrvTFTP, ProtoTFTP}, {SrvFTP, ProtoFTP}, {SrvSFTP, ProtoSFTP}, {SrvSFTP, ProtoSCP}} {
		t.Run(string(proto.cli), func(t *testing.T) {
			e := newEnv(t)
			users := []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}}
			if proto.srv == SrvTFTP {
				users = nil
			}
			ro := e.start(ServerConfig{Name: "ro", Protocol: proto.srv, Bind: []string{"127.0.0.1:0"}, Root: "misc",
				Users: users, Persistent: true})
			rw := e.start(ServerConfig{Name: "rw", Protocol: proto.srv, Bind: []string{"127.0.0.1:0"}, Root: "misc",
				Users: users, Persistent: true, AllowUpload: true, UploadQuota: 1000, MaxFileSize: 800})
			e.writeLocal("misc/small.bin", payload(600))
			e.writeLocal("misc/big.bin", payload(900))
			// Not testutil.Timeout: for TFTP the idle timeout also sets the
			// retransmit interval (idle/5), and a huge one turns one late
			// datagram under load into a minutes-long stall. 10s = 2s
			// retransmits, tolerant of a loaded CI host.
			mk := func(st ServiceStatus, local string) Request {
				h, p := hostPort(t, st.Listening[0])
				return Request{Protocol: proto.cli, Direction: Put, Host: h, Port: p, RemotePath: "/" + strings.TrimPrefix(local, "misc/"),
					LocalPath: local, CredentialRef: "vault:alice", InsecureIgnoreHostKey: true, IdleTimeout: contracts.Duration(10 * time.Second)}
			}
			if _, err := e.client.Run(e.ctx, mk(ro, "misc/small.bin"), nil); err == nil {
				t.Error("upload to read-only service succeeded")
			}
			if _, err := os.Stat(e.srvFile("misc/small.bin")); err == nil {
				t.Error("read-only service stored a file")
			}
			if _, err := e.client.Run(e.ctx, mk(rw, "misc/big.bin"), nil); err == nil {
				t.Error("oversize upload succeeded")
			}
			if proto.srv == SrvTFTP {
				// The server discards the upload before it sends ERROR, so by
				// the time the client sees the rejection the quota is free
				// and the temp file gone (no waiting needed).
				if st, _ := e.sm.Get("rw"); st.BytesUploaded != 0 {
					t.Errorf("rejected upload still holds %d quota bytes", st.BytesUploaded)
				}
				if n := countTemp(e.srvFile("misc")); n != 0 {
					t.Errorf("rejected upload left %d temp files", n)
				}
			}
			if _, err := e.client.Run(e.ctx, mk(rw, "misc/small.bin"), nil); err != nil {
				t.Fatalf("small upload: %v", err)
			}
			// Second 600-byte upload exceeds the 1000-byte quota.
			r := mk(rw, "misc/small.bin")
			r.RemotePath = "/small2.bin"
			if _, err := e.client.Run(e.ctx, r, nil); err == nil {
				t.Error("quota not enforced")
			}
			for _, n := range []string{"big.bin", "small2.bin"} {
				if fi, err := os.Stat(e.srvFile("misc/" + n)); err == nil {
					// sftp may create an (empty) target only via rename on close; must not be complete.
					t.Errorf("%s stored (%d bytes)", n, fi.Size())
				}
			}
			if n := tempEntries(t, e.srvFile("misc")); n != 0 {
				t.Errorf("%d temp files left", n)
			}
		})
	}
}

func TestAuthFailures(t *testing.T) {
	e := newEnv(t)
	users := []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}}
	ftpSt := e.start(ServerConfig{Name: "ftp", Protocol: SrvFTP, Bind: []string{"127.0.0.1:0"}, Users: users, Persistent: true})
	sshSt := e.start(ServerConfig{Name: "ssh", Protocol: SrvSFTP, Bind: []string{"127.0.0.1:0"}, Users: users, Persistent: true})
	e.writeSrv("misc/a.txt", []byte("a"))
	fh, fp := hostPort(t, ftpSt.Listening[0])
	sh, sp := hostPort(t, sshSt.Listening[0])
	cases := []Request{
		{Protocol: ProtoFTP, Host: fh, Port: fp, CredentialRef: "vault:bad"},
		{Protocol: ProtoFTP, Host: fh, Port: fp},                                                             // anonymous not enabled
		{Protocol: ProtoFTPS, Host: fh, Port: fp, CredentialRef: "vault:alice", TLSInsecureSkipVerify: true}, // ftp server without cert: AUTH refused
		{Protocol: ProtoSFTP, Host: sh, Port: sp, CredentialRef: "vault:bad", InsecureIgnoreHostKey: true},
		{Protocol: ProtoSFTP, Host: sh, Port: sp, CredentialRef: "vault:alice", HostKeyFingerprint: "SHA256:wrong"},
		{Protocol: ProtoSFTP, Host: sh, Port: sp, CredentialRef: "vault:missing", InsecureIgnoreHostKey: true},
	}
	for i, r := range cases {
		r.Direction, r.RemotePath, r.LocalPath = Get, "/misc/a.txt", "misc/a.txt"
		r.ConnectTimeout = contracts.Duration(5 * time.Second)
		if _, err := e.client.Run(e.ctx, r, nil); err == nil {
			t.Errorf("case %d (%s): expected auth failure", i, r.Protocol)
		}
	}
	// Correct pinned host key works.
	signer, err := LoadOrCreateHostKey(HostKeyPath(e.sm.deps.stateDir, "ssh"))
	if err != nil {
		t.Fatal(err)
	}
	ok := Request{Protocol: ProtoSFTP, Direction: Get, Host: sh, Port: sp, CredentialRef: "vault:alice",
		HostKeyFingerprint: ssh.FingerprintSHA256(signer.PublicKey()), RemotePath: "/misc/a.txt", LocalPath: "misc/a.txt"}
	if _, err := e.client.Run(e.ctx, ok, nil); err != nil {
		t.Fatalf("pinned host key: %v", err)
	}
	// Host key is persisted across restarts.
	e.sm.Stop(e.ctx, "ssh")
	st, err := e.sm.Start(e.ctx, "ssh")
	if err != nil {
		t.Fatal(err)
	}
	ok.Port = func() int { _, p := hostPort(t, st.Listening[0]); return p }()
	ok.Overwrite = true
	if _, err := e.client.Run(e.ctx, ok, nil); err != nil {
		t.Fatalf("host key changed after restart: %v", err)
	}
}

func TestFTPAnonymousReadOnly(t *testing.T) {
	e := newEnv(t)
	st := e.start(ServerConfig{Name: "anon", Protocol: SrvFTP, Bind: []string{"127.0.0.1:0"}, Anonymous: true,
		AllowUpload: true, Persistent: true})
	e.writeSrv("misc/a.txt", []byte("hello"))
	h, p := hostPort(t, st.Listening[0])
	if _, err := e.client.Run(e.ctx, Request{Protocol: ProtoFTP, Direction: Get, Host: h, Port: p,
		RemotePath: "misc/a.txt", LocalPath: "misc/a.txt"}, nil); err != nil {
		t.Fatal(err)
	}
	if string(e.readLocal("misc/a.txt")) != "hello" {
		t.Error("anon get")
	}
	if _, err := e.client.Run(e.ctx, Request{Protocol: ProtoFTP, Direction: Put, Host: h, Port: p,
		RemotePath: "misc/b.txt", LocalPath: "misc/a.txt"}, nil); err == nil {
		t.Error("anonymous upload allowed")
	}
}

func TestClientCancellationAndRateLimit(t *testing.T) {
	e := newEnv(t)
	st := e.start(ServerConfig{Name: "sftp", Protocol: SrvSFTP, Bind: []string{"127.0.0.1:0"}, Persistent: true,
		Users: []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}}})
	e.writeSrv("misc/big.bin", payload(400_000))
	h, p := hostPort(t, st.Listening[0])
	req := Request{Protocol: ProtoSFTP, Direction: Get, Host: h, Port: p, RemotePath: "/misc/big.bin", LocalPath: "misc/big.bin",
		CredentialRef: "vault:alice", InsecureIgnoreHostKey: true, RateLimit: 100_000}
	ctx, cancel := context.WithTimeout(e.ctx, 700*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := e.client.Run(ctx, req, nil)
	if err == nil {
		t.Fatal("rate-limited 400kB at 100kB/s finished in <0.7s")
	}
	if time.Since(start) > 5*time.Second {
		t.Error("cancellation too slow")
	}
	if _, err := os.Stat(filepath.Join(e.localDir, "misc", "big.bin")); err == nil {
		t.Error("cancelled transfer left a file")
	}
	// Overall timeout maps to unavailable.
	req.Timeout = contracts.Duration(300 * time.Millisecond)
	_, err = e.client.Run(e.ctx, req, nil)
	var ce *contracts.Error
	if !errors.As(err, &ce) {
		t.Fatalf("timeout err %v", err)
	}
}
