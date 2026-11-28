package transfer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// sshServer is an SSH server exposing only the sftp subsystem and the
// legacy scp exec command, chrooted to the service root. No shell, no
// port forwarding.
type sshServer struct {
	b     *base
	cfg   *ssh.ServerConfig
	mu    sync.Mutex
	lns   []net.Listener
	conns map[net.Conn]struct{}
	wg    sync.WaitGroup
	done  chan struct{}
}

// LoadOrCreateHostKey returns the persisted ed25519 host key at file,
// generating it (0600) on first use.
func LoadOrCreateHostKey(file string) (ssh.Signer, error) {
	if b, err := os.ReadFile(file); err == nil {
		return ssh.ParsePrivateKey(b)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	blk, err := ssh.MarshalPrivateKey(priv, "csd transfer host key")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return nil, err
	}
	data := pem.EncodeToMemory(blk)
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, file); err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(data)
}

// HostKeyPath is where the host key of service name is persisted.
func HostKeyPath(stateDir, name string) string {
	return filepath.Join(stateDir, "ssh", name+"_ed25519_key")
}

func (s *sshServer) serverConfig() (*ssh.ServerConfig, error) {
	signer, err := LoadOrCreateHostKey(HostKeyPath(s.b.deps.stateDir, s.b.cfg.Name))
	if err != nil {
		return nil, err
	}
	keys := map[string][]ssh.PublicKey{}
	for _, u := range s.b.cfg.Users {
		for _, line := range u.AuthorizedKeys {
			pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
			if err != nil {
				return nil, contracts.Errf(contracts.ErrInvalid, "invalid authorized key for "+u.Username)
			}
			keys[u.Username] = append(keys[u.Username], pk)
		}
	}
	cfg := &ssh.ServerConfig{
		MaxAuthTries:  3,
		ServerVersion: "SSH-2.0-csd-transfer",
		PasswordCallback: func(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if _, ok := s.b.authPassword(context.Background(), meta.User(), string(pass)); ok {
				return &ssh.Permissions{Extensions: map[string]string{"user": meta.User()}}, nil
			}
			time.Sleep(200 * time.Millisecond)
			return nil, errors.New("denied")
		},
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			kb := key.Marshal()
			for _, k := range keys[meta.User()] {
				if bytes.Equal(k.Marshal(), kb) {
					return &ssh.Permissions{Extensions: map[string]string{"user": meta.User()}}, nil
				}
			}
			return nil, errors.New("denied")
		},
	}
	cfg.AddHostKey(signer)
	return cfg, nil
}

func (s *sshServer) listen(_ context.Context, addrs []string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := s.serverConfig()
	if err != nil {
		return nil, err
	}
	s.cfg = cfg
	s.conns = map[net.Conn]struct{}{}
	s.done = make(chan struct{})
	var got []string
	for _, a := range addrs {
		ln, err := net.Listen("tcp", a)
		if err != nil {
			return nil, bindHint(a, err)
		}
		s.lns = append(s.lns, ln)
		got = append(got, ln.Addr().String())
		s.wg.Add(1)
		go s.accept(ln)
	}
	return got, nil
}

func (s *sshServer) accept(ln net.Listener) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-s.done:
				return
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		if !s.b.acquire() {
			c.Close()
			continue
		}
		s.mu.Lock()
		s.conns[c] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.b.release()
			s.handleConn(c)
			c.Close()
			s.mu.Lock()
			delete(s.conns, c)
			s.mu.Unlock()
		}()
	}
}

func (s *sshServer) shutdown(_ context.Context) error {
	s.mu.Lock()
	if s.done != nil {
		close(s.done)
	}
	for _, ln := range s.lns {
		ln.Close()
	}
	for c := range s.conns {
		c.Close()
	}
	s.lns = nil
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}

func (s *sshServer) user(name string) *ServerUser {
	for i := range s.b.cfg.Users {
		if s.b.cfg.Users[i].Username == name {
			return &s.b.cfg.Users[i]
		}
	}
	return nil
}

func (s *sshServer) handleConn(c net.Conn) {
	ic := &idleConn{Conn: c, idle: time.Duration(s.b.cfg.IdleTimeout)}
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	sc, chans, reqs, err := ssh.NewServerConn(ic, s.cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	u := s.user(sc.Permissions.Extensions["user"])
	var wg sync.WaitGroup
	defer wg.Wait()
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "only session channels")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.session(ch, creqs, u)
		}()
	}
}

func exitStatus(ch ssh.Channel, code uint32) {
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
}

func (s *sshServer) session(ch ssh.Channel, reqs <-chan *ssh.Request, u *ServerUser) {
	defer ch.Close()
	for req := range reqs {
		switch req.Type {
		case "subsystem":
			var p struct{ Name string }
			if ssh.Unmarshal(req.Payload, &p) != nil || p.Name != "sftp" {
				_ = req.Reply(false, nil)
				continue
			}
			_ = req.Reply(true, nil)
			go ssh.DiscardRequests(reqs)
			h := &sftpHandler{b: s.b, user: u}
			srv := sftp.NewRequestServer(ch, sftp.Handlers{FileGet: h, FilePut: h, FileCmd: h, FileList: h})
			err := srv.Serve()
			srv.Close()
			if err != nil && err != io.EOF {
				exitStatus(ch, 1)
			} else {
				exitStatus(ch, 0)
			}
			return
		case "exec":
			var p struct{ Command string }
			if ssh.Unmarshal(req.Payload, &p) != nil {
				_ = req.Reply(false, nil)
				continue
			}
			_ = req.Reply(true, nil)
			go ssh.DiscardRequests(reqs)
			exitStatus(ch, s.scp(ch, p.Command, u))
			return
		case "env", "pty-req":
			_ = req.Reply(req.Type == "env", nil)
		default:
			_ = req.Reply(false, nil)
		}
	}
}

// shellSplit splits a command line honouring single/double quotes and
// backslash escapes (enough for scp's generated command lines).
func shellSplit(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inWord := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return nil, errors.New("unterminated quote")
			}
			cur.WriteString(s[i+1 : i+1+j])
			i += j + 1
			inWord = true
		case ch == '"':
			i++
			for ; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				cur.WriteByte(s[i])
			}
			if i >= len(s) {
				return nil, errors.New("unterminated quote")
			}
			inWord = true
		case ch == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
			inWord = true
		case ch == ' ' || ch == '\t':
			if inWord {
				out = append(out, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteByte(ch)
			inWord = true
		}
	}
	if inWord {
		out = append(out, cur.String())
	}
	return out, nil
}

// parseSCPCommand returns the mode ('t' sink / 'f' source) and target.
func parseSCPCommand(cmd string) (byte, string, error) {
	args, err := shellSplit(cmd)
	if err != nil || len(args) < 3 || args[0] != "scp" {
		return 0, "", errors.New("only scp is supported")
	}
	var mode byte
	var target string
	for i, a := range args[1:] {
		if a == "--" {
			if i+2 < len(args) {
				target = args[i+2]
			}
			break
		}
		if strings.HasPrefix(a, "-") {
			for _, f := range a[1:] {
				switch f {
				case 't', 'f':
					if mode != 0 {
						return 0, "", errors.New("conflicting scp modes")
					}
					mode = byte(f)
				case 'v', 'p', 'd', 'q':
				case 'r':
					return 0, "", errors.New("recursive scp is not supported")
				default:
					return 0, "", fmt.Errorf("unsupported scp flag -%c", f)
				}
			}
			continue
		}
		target = a
	}
	if mode == 0 || target == "" {
		return 0, "", errors.New("scp: missing -t/-f or target")
	}
	return mode, target, nil
}

func scpFail(w io.Writer, msg string) uint32 {
	fmt.Fprintf(w, "\x01scp: %s\n", msg)
	return 1
}

// scp runs the legacy scp sink (-t) or source (-f) protocol.
func (s *sshServer) scp(ch ssh.Channel, cmd string, u *ServerUser) uint32 {
	mode, target, err := parseSCPCommand(cmd)
	if err != nil {
		fmt.Fprintf(ch.Stderr(), "%v\n", err)
		return scpFail(ch, err.Error())
	}
	rel, err := s.b.root.rel(target)
	if err != nil {
		return scpFail(ch, "invalid path")
	}
	br := bufio.NewReader(ch)
	if mode == 'f' {
		return s.scpSource(ch, br, rel)
	}
	if !s.b.canWrite(u) {
		return scpFail(ch, "permission denied")
	}
	return s.scpSink(ch, br, rel)
}

func (s *sshServer) scpSource(ch ssh.Channel, br *bufio.Reader, rel string) uint32 {
	if err := scpAck(br); err != nil {
		return 1
	}
	f, err := s.b.root.r.Open(rel)
	if err != nil {
		return scpFail(ch, "no such file")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return scpFail(ch, "not a regular file")
	}
	fmt.Fprintf(ch, "C%04o %d %s\n", fi.Mode().Perm(), fi.Size(), fi.Name())
	if err := scpAck(br); err != nil {
		return 1
	}
	s.b.downloads.Add(1)
	if _, err := io.CopyN(ch, f, fi.Size()); err != nil {
		return 1
	}
	if _, err := ch.Write([]byte{0}); err != nil {
		return 1
	}
	if err := scpAck(br); err != nil {
		return 1
	}
	return 0
}

func (s *sshServer) scpSink(ch ssh.Channel, br *bufio.Reader, rel string) uint32 {
	isDir := false
	if fi, err := s.b.root.r.Stat(rel); err == nil && fi.IsDir() {
		isDir = true
	}
	ch.Write([]byte{0})
	for {
		b, err := br.ReadByte()
		if err == io.EOF {
			return 0
		}
		if err != nil {
			return 1
		}
		line, err := br.ReadString('\n')
		if err != nil || len(line) > ftpMaxLine {
			return 1
		}
		switch b {
		case 'T':
			ch.Write([]byte{0})
			continue
		case 'C':
		case 'D', 'E':
			return scpFail(ch, "directories are not supported")
		default:
			return scpFail(ch, "protocol error")
		}
		size, name, err := parseSCPHeader("C" + line)
		if err != nil {
			return scpFail(ch, "bad header")
		}
		if max := s.b.cfg.MaxFileSize; max > 0 && size > max {
			return scpFail(ch, "file exceeds maximum size")
		}
		dst := rel
		if isDir {
			dst = path.Join(rel, name)
		}
		up, err := s.b.root.create(dst, s.b.cfg.MaxFileSize, s.b.quota)
		if err != nil {
			return scpFail(ch, "cannot create file")
		}
		ch.Write([]byte{0})
		if _, err := io.CopyN(up, br, size); err != nil {
			up.Abort()
			var ce *contracts.Error
			if errors.As(err, &ce) {
				return scpFail(ch, ce.Message)
			}
			return 1
		}
		if err := scpAck(br); err != nil {
			up.Abort()
			return 1
		}
		if err := up.Commit(); err != nil {
			return scpFail(ch, "cannot store file")
		}
		s.b.uploads.Add(1)
		ch.Write([]byte{0})
	}
}

// sftpHandler implements pkg/sftp request handlers over the chroot.
type sftpHandler struct {
	b    *base
	user *ServerUser
}

func (h *sftpHandler) rel(r *sftp.Request) (string, error) {
	rel, err := h.b.root.rel(r.Filepath)
	if err != nil {
		return "", os.ErrNotExist
	}
	return rel, nil
}

func (h *sftpHandler) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	rel, err := h.rel(r)
	if err != nil {
		return nil, err
	}
	f, err := h.b.root.r.Open(rel)
	if err != nil {
		return nil, os.ErrNotExist
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, os.ErrNotExist
	}
	h.b.downloads.Add(1)
	return f, nil
}

// sftpUpload commits on Close unless the transfer failed.
type sftpUpload struct {
	*upload
	b      *base
	failed bool
}

func (u *sftpUpload) TransferError(error) { u.failed = true }

func (u *sftpUpload) WriteAt(p []byte, off int64) (int, error) {
	n, err := u.upload.WriteAt(p, off)
	if err != nil {
		u.failed = true
	}
	return n, err
}

func (u *sftpUpload) Close() error {
	if u.failed {
		u.Abort()
		return sftp.ErrSSHFxFailure
	}
	if err := u.Commit(); err != nil {
		return err
	}
	u.b.uploads.Add(1)
	return nil
}

func (h *sftpHandler) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	if !h.b.canWrite(h.user) {
		return nil, sftp.ErrSSHFxPermissionDenied
	}
	rel, err := h.rel(r)
	if err != nil {
		return nil, err
	}
	up, err := h.b.root.create(rel, h.b.cfg.MaxFileSize, h.b.quota)
	if err != nil {
		return nil, sftp.ErrSSHFxFailure
	}
	return &sftpUpload{upload: up, b: h.b}, nil
}

func (h *sftpHandler) Filecmd(r *sftp.Request) error {
	if r.Method == "Setstat" {
		return nil // ignore chmod/utimes
	}
	if !h.b.canWrite(h.user) {
		return sftp.ErrSSHFxPermissionDenied
	}
	rel, err := h.rel(r)
	if err != nil || rel == "." {
		return sftp.ErrSSHFxPermissionDenied
	}
	root := h.b.root.r
	switch r.Method {
	case "Rename", "PosixRename":
		to, err := h.b.root.rel(r.Target)
		if err != nil || to == "." {
			return sftp.ErrSSHFxPermissionDenied
		}
		if r.Method == "Rename" {
			if _, err := root.Lstat(to); err == nil {
				return sftp.ErrSSHFxFailure
			}
		}
		return root.Rename(rel, to)
	case "Rmdir":
		return root.Remove(rel)
	case "Remove":
		fi, err := root.Lstat(rel)
		if err != nil {
			return os.ErrNotExist
		}
		if fi.IsDir() {
			return sftp.ErrSSHFxFailure
		}
		return root.Remove(rel)
	case "Mkdir":
		return root.Mkdir(rel, 0o750)
	}
	return sftp.ErrSSHFxOpUnsupported // Symlink, Link
}

// PosixRename implements sftp.PosixRenameFileCmder (overwrite allowed).
func (h *sftpHandler) PosixRename(r *sftp.Request) error {
	r.Method = "PosixRename"
	return h.Filecmd(r)
}

type listerAt []os.FileInfo

func (l listerAt) ListAt(out []os.FileInfo, off int64) (int, error) {
	if off >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(out, l[off:])
	if n < len(out) {
		return n, io.EOF
	}
	return n, nil
}

func (h *sftpHandler) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	rel, err := h.rel(r)
	if err != nil {
		return nil, err
	}
	root := h.b.root.r
	switch r.Method {
	case "List":
		d, err := root.Open(rel)
		if err != nil {
			return nil, os.ErrNotExist
		}
		defer d.Close()
		ents, err := d.ReadDir(5000)
		if err != nil && err != io.EOF {
			return nil, sftp.ErrSSHFxFailure
		}
		var out listerAt
		for _, e := range ents {
			if hidden(e.Name()) {
				continue
			}
			if fi, err := root.Stat(path.Join(rel, e.Name())); err == nil {
				out = append(out, fi)
			}
		}
		return out, nil
	case "Stat", "Lstat":
		fi, err := root.Stat(rel)
		if err != nil {
			return nil, os.ErrNotExist
		}
		return listerAt{fi}, nil
	}
	return nil, sftp.ErrSSHFxOpUnsupported
}
