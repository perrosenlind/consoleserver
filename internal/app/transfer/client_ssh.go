package transfer

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type sshClient struct {
	d   *net.Dialer
	scp bool
}

func hostKeyCallback(req *Request) ssh.HostKeyCallback {
	if req.InsecureIgnoreHostKey {
		return ssh.InsecureIgnoreHostKey() //nolint:gosec // explicit operator opt-in
	}
	want := req.HostKeyFingerprint
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if got := ssh.FingerprintSHA256(key); !secureEqual(got, want) {
			return contracts.Errf(contracts.ErrForbidden, "host key mismatch: got "+got)
		}
		return nil
	}
}

func sshAuth(cred Credential) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if len(cred.PrivateKey) > 0 {
		var signer ssh.Signer
		var err error
		if cred.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(cred.PrivateKey, []byte(cred.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(cred.PrivateKey)
		}
		if err != nil {
			return nil, contracts.Errf(contracts.ErrInvalid, "cannot parse private key")
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if cred.Password != "" {
		pw := cred.Password
		methods = append(methods, ssh.Password(pw),
			ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
				ans := make([]string, len(qs))
				for i := range ans {
					ans[i] = pw
				}
				return ans, nil
			}))
	}
	return methods, nil
}

func (s *sshClient) connect(ctx context.Context, req *Request, cred Credential) (*ssh.Client, func(), error) {
	auth, err := sshAuth(cred)
	if err != nil {
		return nil, nil, err
	}
	user := cred.Username
	if user == "" {
		return nil, nil, contracts.Errf(contracts.ErrInvalid, "username required for "+string(req.Protocol))
	}
	conn, err := s.d.DialContext(ctx, "tcp", req.addr())
	if err != nil {
		return nil, nil, err
	}
	ic := &idleConn{Conn: conn, idle: time.Duration(req.IdleTimeout)}
	cfg := &ssh.ClientConfig{User: user, Auth: auth, HostKeyCallback: hostKeyCallback(req),
		Timeout: time.Duration(req.ConnectTimeout)}
	_ = conn.SetDeadline(time.Now().Add(time.Duration(req.ConnectTimeout)))
	cc, chans, reqs, err := ssh.NewClientConn(ic, req.addr(), cfg)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	client := ssh.NewClient(cc, chans, reqs)
	stop := context.AfterFunc(ctx, func() { client.Close() })
	return client, func() { stop(); client.Close() }, nil
}

func (s *sshClient) open(ctx context.Context, req *Request, cred Credential) (io.ReadCloser, int64, error) {
	client, closeConn, err := s.connect(ctx, req, cred)
	if err != nil {
		return nil, 0, err
	}
	if s.scp {
		r, size, err := scpGet(client, req.RemotePath)
		if err != nil {
			closeConn()
			return nil, 0, err
		}
		return &onceCloser{Reader: r, close: func() error { err := r.Close(); closeConn(); return err }}, size, nil
	}
	sc, err := sftp.NewClient(client)
	if err != nil {
		closeConn()
		return nil, 0, err
	}
	f, err := sc.Open(req.RemotePath)
	if err != nil {
		sc.Close()
		closeConn()
		return nil, 0, err
	}
	size := int64(-1)
	if fi, err := f.Stat(); err == nil {
		size = fi.Size()
	}
	return &onceCloser{Reader: f, close: func() error {
		err := f.Close()
		sc.Close()
		closeConn()
		return err
	}}, size, nil
}

func (s *sshClient) store(ctx context.Context, req *Request, cred Credential, r io.Reader, size int64) error {
	client, closeConn, err := s.connect(ctx, req, cred)
	if err != nil {
		return err
	}
	defer closeConn()
	if s.scp {
		return scpPut(client, req.RemotePath, r, size)
	}
	sc, err := sftp.NewClient(client)
	if err != nil {
		return err
	}
	defer sc.Close()
	f, err := sc.OpenFile(req.RemotePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// shellQuote single-quotes s for a POSIX shell (remote scp command line).
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// scpAck reads one scp status byte: 0 ok, 1 warning, 2 fatal (+ message).
func scpAck(r *bufio.Reader) error {
	b, err := r.ReadByte()
	if err != nil {
		return err
	}
	if b == 0 {
		return nil
	}
	msg, _ := r.ReadString('\n')
	return contracts.Errf(contracts.ErrUnavailable, "scp: "+strings.TrimSpace(msg))
}

// scpPut sends one file using the legacy rcp/scp sink protocol.
func scpPut(client *ssh.Client, remote string, r io.Reader, size int64) error {
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	stdin, err := sess.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return err
	}
	if err := sess.Start("scp -t " + shellQuote(remote)); err != nil {
		return err
	}
	br := bufio.NewReader(stdout)
	if err := scpAck(br); err != nil {
		return err
	}
	name := path.Base(remote)
	if strings.HasSuffix(remote, "/") {
		name = "upload.bin"
	}
	if _, err := fmt.Fprintf(stdin, "C0644 %d %s\n", size, name); err != nil {
		return err
	}
	if err := scpAck(br); err != nil {
		return err
	}
	n, err := io.CopyN(stdin, r, size)
	if err != nil {
		return fmt.Errorf("scp: sent %d of %d bytes: %w", n, size, err)
	}
	if _, err := stdin.Write([]byte{0}); err != nil {
		return err
	}
	if err := scpAck(br); err != nil {
		return err
	}
	stdin.Close()
	return sess.Wait()
}

type scpReader struct {
	io.Reader
	sess  *ssh.Session
	br    *bufio.Reader
	stdin io.WriteCloser
	lr    *io.LimitedReader
}

// Close verifies the trailing status byte once the body was read fully.
func (s *scpReader) Close() error {
	defer s.sess.Close()
	if s.lr.N != 0 {
		return contracts.Errf(contracts.ErrUnavailable, "scp: transfer incomplete")
	}
	if err := scpAck(s.br); err != nil {
		return err
	}
	_, _ = s.stdin.Write([]byte{0})
	s.stdin.Close()
	return nil
}

// parseSCPHeader parses "C<mode> <size> <name>".
func parseSCPHeader(line string) (int64, string, error) {
	line = strings.TrimRight(line, "\n")
	if !strings.HasPrefix(line, "C") {
		return 0, "", contracts.Errf(contracts.ErrInvalid, "scp: unexpected header")
	}
	parts := strings.SplitN(line[1:], " ", 3)
	if len(parts) != 3 {
		return 0, "", contracts.Errf(contracts.ErrInvalid, "scp: malformed header")
	}
	if _, err := strconv.ParseUint(parts[0], 8, 32); err != nil {
		return 0, "", contracts.Errf(contracts.ErrInvalid, "scp: bad mode")
	}
	size, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || size < 0 {
		return 0, "", contracts.Errf(contracts.ErrInvalid, "scp: bad size")
	}
	name := parts[2]
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return 0, "", contracts.Errf(contracts.ErrInvalid, "scp: bad file name")
	}
	return size, name, nil
}

// scpGet requests one file using the legacy scp source protocol.
func scpGet(client *ssh.Client, remote string) (io.ReadCloser, int64, error) {
	sess, err := client.NewSession()
	if err != nil {
		return nil, 0, err
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		sess.Close()
		return nil, 0, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		sess.Close()
		return nil, 0, err
	}
	if err := sess.Start("scp -f " + shellQuote(remote)); err != nil {
		sess.Close()
		return nil, 0, err
	}
	fail := func(err error) (io.ReadCloser, int64, error) { sess.Close(); return nil, 0, err }
	if _, err := stdin.Write([]byte{0}); err != nil {
		return fail(err)
	}
	br := bufio.NewReader(stdout)
	for {
		b, err := br.ReadByte()
		if err != nil {
			return fail(contracts.Errf(contracts.ErrUnavailable, "scp: no response"))
		}
		switch b {
		case 'T': // timestamps: acknowledge and continue
			if _, err := br.ReadString('\n'); err != nil {
				return fail(err)
			}
			if _, err := stdin.Write([]byte{0}); err != nil {
				return fail(err)
			}
			continue
		case 1, 2:
			msg, _ := br.ReadString('\n')
			return fail(contracts.Errf(contracts.ErrUnavailable, "scp: "+strings.TrimSpace(msg)))
		case 'C':
			line, err := br.ReadString('\n')
			if err != nil {
				return fail(err)
			}
			size, _, err := parseSCPHeader("C" + line)
			if err != nil {
				return fail(err)
			}
			if _, err := stdin.Write([]byte{0}); err != nil {
				return fail(err)
			}
			lr := &io.LimitedReader{R: br, N: size}
			return &scpReader{Reader: lr, sess: sess, br: br, stdin: stdin, lr: lr}, size, nil
		default:
			return fail(contracts.Errf(contracts.ErrInvalid, "scp: unsupported response (directories are not supported)"))
		}
	}
}
