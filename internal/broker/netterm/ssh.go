package netterm

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/perrosenlind/consoleserver/internal/broker/backend"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var errEOF = io.EOF

// SSHOptions configures DialSSH.
type SSHOptions struct {
	Profile  Profile
	Kind     contracts.SessionKind // passed to Creds; default KindSSH
	Target   string                // session target, passed to Creds
	Creds    CredentialProvider    // nil: no secrets (username from Profile only)
	HostKeys HostKeyPolicy         // required
	Cols     int                   // default 80
	Rows     int                   // default 24
	Logger   *slog.Logger
	Dial     DialFunc // optional
}

// SSH is an interactive SSH shell session endpoint.
type SSH struct {
	client  *ssh.Client
	sess    *ssh.Session
	stdin   io.WriteCloser
	stdout  io.Reader
	stderr  io.Reader
	log     *slog.Logger
	mu      sync.Mutex
	closed  bool
	sinkMu  sync.Mutex
	closeCh chan struct{}
}

var (
	_ backend.Endpoint = (*SSH)(nil)
	_ backend.Breaker  = (*SSH)(nil)
)

func authMethods(c Credentials) ([]ssh.AuthMethod, error) {
	var am []ssh.AuthMethod
	if len(c.PrivateKey) > 0 {
		var signer ssh.Signer
		var err error
		if len(c.Passphrase) > 0 {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(c.PrivateKey, c.Passphrase)
		} else {
			signer, err = ssh.ParsePrivateKey(c.PrivateKey)
		}
		if err != nil {
			// Never include key material in the message.
			return nil, contracts.Errf(contracts.ErrInvalid, "netterm: cannot parse private key")
		}
		am = append(am, ssh.PublicKeys(signer))
	}
	if len(c.Password) > 0 {
		pw := string(c.Password)
		am = append(am, ssh.Password(pw), ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			ans := make([]string, len(qs))
			for i := range ans {
				ans[i] = pw
			}
			return ans, nil
		}))
	}
	return am, nil
}

// DialSSH connects, authenticates, requests a pty and starts a shell.
func DialSSH(ctx context.Context, o SSHOptions) (*SSH, error) {
	if o.HostKeys == nil {
		return nil, contracts.Errf(contracts.ErrInvalid, "netterm: host key policy required")
	}
	if o.Kind == "" {
		o.Kind = contracts.KindSSH
	}
	if o.Cols <= 0 {
		o.Cols = 80
	}
	if o.Rows <= 0 {
		o.Rows = 24
	}
	log := o.Logger
	if log == nil {
		log = slog.Default()
	}
	p := o.Profile
	addr, err := p.address(contracts.KindSSH)
	if err != nil {
		return nil, err
	}
	var creds Credentials
	if o.Creds != nil {
		if creds, err = o.Creds.Credentials(ctx, o.Kind, o.Target, p); err != nil {
			return nil, err
		}
	}
	user := creds.Username
	if user == "" {
		user = p.Username
	}
	if user == "" {
		return nil, contracts.Errf(contracts.ErrInvalid, "netterm: ssh username required")
	}
	am, err := authMethods(creds)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            am,
		HostKeyCallback: o.HostKeys.Check,
		Timeout:         p.timeout(),
	}
	conn, err := dialTCP(ctx, p, addr, o.Dial)
	if err != nil {
		return nil, err
	}
	// Bound the handshake by the connect timeout and the caller's ctx.
	conn.SetDeadline(time.Now().Add(p.timeout()))
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	cc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	stop()
	if err != nil {
		conn.Close()
		var km *KeyMismatchError
		if errors.As(err, &km) {
			return nil, km
		}
		return nil, contracts.Errf(contracts.ErrUnavailable, "netterm: ssh handshake with "+addr+": "+err.Error())
	}
	conn.SetDeadline(time.Time{})
	client := ssh.NewClient(cc, chans, reqs)
	s, err := openShell(client, p.term(), o.Cols, o.Rows)
	if err != nil {
		client.Close()
		return nil, err
	}
	s.log = log.With("ssh", addr, "user", user)
	s.log.Info("ssh session established")
	return s, nil
}

func openShell(client *ssh.Client, term string, cols, rows int) (*SSH, error) {
	sess, err := client.NewSession()
	if err != nil {
		return nil, contracts.Errf(contracts.ErrUnavailable, "netterm: ssh session: "+err.Error())
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		return nil, err
	}
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 115200, ssh.TTY_OP_OSPEED: 115200}
	if err := sess.RequestPty(term, rows, cols, modes); err != nil {
		return nil, contracts.Errf(contracts.ErrUnavailable, "netterm: ssh pty-req: "+err.Error())
	}
	if err := sess.Shell(); err != nil {
		return nil, contracts.Errf(contracts.ErrUnavailable, "netterm: ssh shell: "+err.Error())
	}
	return &SSH{client: client, sess: sess, stdin: stdin, stdout: stdout, stderr: stderr, closeCh: make(chan struct{})}, nil
}

func (s *SSH) pumpTo(r io.Reader, sink backend.Sink, wg *sync.WaitGroup) {
	defer wg.Done()
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			d := append([]byte(nil), buf[:n]...)
			s.sinkMu.Lock()
			sink.RX(time.Now().UnixNano(), d)
			s.sinkMu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

// Run implements backend.Endpoint.
func (s *SSH) Run(ctx context.Context, sink backend.Sink) error {
	sink.State(contracts.SessionActive)
	stop := context.AfterFunc(ctx, func() { s.Close(context.Background()) })
	defer stop()
	var wg sync.WaitGroup
	wg.Add(2)
	go s.pumpTo(s.stdout, sink, &wg)
	go s.pumpTo(s.stderr, sink, &wg)
	wg.Wait()
	err := s.sess.Wait()
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if ctx.Err() != nil || closed {
		return nil
	}
	var ee *ssh.ExitError
	var em *ssh.ExitMissingError
	if err == nil || errors.As(err, &ee) || errors.As(err, &em) || isClosedErr(err) {
		if s.log != nil {
			s.log.Info("ssh session ended by remote")
		}
		return nil
	}
	return contracts.Errf(contracts.ErrUnavailable, "netterm: ssh session lost: "+err.Error())
}

// Write implements backend.Endpoint.
func (s *SSH) Write(_ context.Context, p []byte) error {
	if _, err := s.stdin.Write(p); err != nil {
		return backend.Unavailable("netterm: ssh write: " + err.Error())
	}
	return nil
}

// Resize sends an SSH window-change request.
func (s *SSH) Resize(_ context.Context, cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return contracts.Errf(contracts.ErrInvalid, "netterm: invalid size")
	}
	return s.sess.WindowChange(rows, cols)
}

// SendBreak sends an RFC 4335 "break" request.
func (s *SSH) SendBreak(_ context.Context, d time.Duration) error {
	ms := uint32(d / time.Millisecond)
	ok, err := s.sess.SendRequest("break", true, ssh.Marshal(struct{ Ms uint32 }{ms}))
	if err != nil {
		return backend.Unavailable("netterm: ssh break: " + err.Error())
	}
	if !ok {
		return backend.Unsupported("break (refused by server)")
	}
	return nil
}

// Close implements backend.Endpoint. It is idempotent.
func (s *SSH) Close(context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.closeCh)
	s.mu.Unlock()
	s.sess.Close()
	err := s.client.Close()
	if isClosedErr(err) {
		return nil
	}
	var oe *net.OpError
	if errors.As(err, &oe) {
		return nil
	}
	return err
}
