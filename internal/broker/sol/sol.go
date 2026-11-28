// Package sol implements Serial-over-IP listeners (§35): raw TCP and RFC 2217
// (Telnet COM-PORT-OPTION). Every TCP client is an ordinary session
// attachment (Source TCP / RFC2217): RX fan-out continues to every other
// client, TX follows the session TX mode, and RFC 2217 physical configuration
// changes go through the session configuration lock (ADR-003), acquired
// implicitly for the requesting client. If someone else holds the lock the
// change is refused and the client is told the current values.
package sol

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Broker is the narrow broker view the listeners need. session.Manager
// implements it.
type Broker interface {
	contracts.Broker
	PortState(ctx context.Context, sessionID string) (contracts.SerialSettings, contracts.ModemLines, error)
}

// Protocol selects the listener flavour.
type Protocol string

const (
	ProtoRaw     Protocol = "raw"
	ProtoRFC2217 Protocol = "rfc2217"
)

// Defaults.
const (
	DefaultMaxClients = 4
	DefaultLockTTL    = 30 * time.Second
	writeTimeout      = 10 * time.Second
	readBuf           = 4096
)

// Config configures one listener (one per exposed adapter).
type Config struct {
	Protocol Protocol
	// Addr is the explicit bind address, e.g. "127.0.0.1:7001". Wildcard
	// addresses must only be used when explicitly configured.
	Addr string
	// MaxClients bounds concurrent clients (default 4). Extra connections
	// are accepted and closed immediately (raw clients get a short notice).
	MaxClients int
	// Session resolves the session id to attach to, typically OpenSession
	// for the adapter (which returns the existing session). Called per
	// connection so a closed session is reopened.
	Session func(ctx context.Context) (string, error)
	// Interactive marks attachments as interactive (affects logging policy).
	// nil means true.
	Interactive *bool
	// LockTTL is the TTL of the implicit RFC 2217 configuration lock
	// (default 30s); it is heartbeated every LockTTL/3 while held.
	LockTTL time.Duration
	Logger  *slog.Logger
}

// Server is a Serial-over-IP listener.
type Server struct {
	b   Broker
	c   Config
	log *slog.Logger

	mu    sync.Mutex
	ln    net.Listener
	conns map[net.Conn]struct{}
	n     atomic.Int64 // active clients
	seq   atomic.Uint64
	wg    sync.WaitGroup
}

// New validates c and returns a server.
func New(b Broker, c Config) (*Server, error) {
	if b == nil {
		return nil, errors.New("sol: nil broker")
	}
	if c.Session == nil {
		return nil, errors.New("sol: Config.Session is required")
	}
	switch c.Protocol {
	case ProtoRaw, ProtoRFC2217:
	case "":
		c.Protocol = ProtoRaw
	default:
		return nil, fmt.Errorf("sol: unknown protocol %q", c.Protocol)
	}
	if c.MaxClients <= 0 {
		c.MaxClients = DefaultMaxClients
	}
	if c.LockTTL <= 0 {
		c.LockTTL = DefaultLockTTL
	}
	l := c.Logger
	if l == nil {
		l = slog.Default()
	}
	return &Server{b: b, c: c, log: l.With("component", "sol", "protocol", string(c.Protocol)), conns: map[net.Conn]struct{}{}}, nil
}

// ListenAndServe binds Config.Addr and serves until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	if s.c.Addr == "" {
		return errors.New("sol: Config.Addr is required")
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.c.Addr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// Addr returns the listening address (nil before Serve).
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

// Clients returns the number of connected clients.
func (s *Server) Clients() int { return int(s.n.Load()) }

// Serve accepts connections on ln until ctx is cancelled, then closes the
// listener and all client connections and waits for them to finish.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
		case <-stop:
		}
		ln.Close()
		s.mu.Lock()
		for c := range s.conns {
			c.Close()
		}
		s.mu.Unlock()
	}()
	var err error
	for {
		var conn net.Conn
		conn, err = ln.Accept()
		if err != nil {
			break
		}
		if s.n.Add(1) > int64(s.c.MaxClients) {
			s.n.Add(-1)
			s.log.Warn("serial-over-ip client limit reached; refusing", "remote", conn.RemoteAddr().String(), "max", s.c.MaxClients)
			if s.c.Protocol == ProtoRaw {
				conn.SetWriteDeadline(time.Now().Add(time.Second))
				conn.Write([]byte("csd: too many clients\r\n"))
			}
			conn.Close()
			continue
		}
		s.mu.Lock()
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.n.Add(-1)
			defer func() {
				s.mu.Lock()
				delete(s.conns, conn)
				s.mu.Unlock()
				conn.Close()
			}()
			s.handle(ctx, conn)
		}()
	}
	s.wg.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// client is one TCP connection.
type client struct {
	s    *Server
	conn net.Conn
	sid  string
	p    contracts.Principal
	rfc  bool

	wmu sync.Mutex // serializes conn writes

	// RFC 2217 state; only touched by the reader goroutine except where noted.
	lockMu     sync.Mutex
	lockHeld   bool
	hbStop     chan struct{}
	breakOn    bool
	lineMask   byte
	modemMask  byte
	notifiedMS bool
}

func (s *Server) handle(ctx context.Context, conn net.Conn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	remote := conn.RemoteAddr().String()
	sid, err := s.c.Session(ctx)
	if err != nil {
		s.log.Warn("serial-over-ip: no session", "remote", remote, "err", err)
		return
	}
	src, prefix := contracts.SourceTCP, "tcp"
	if s.c.Protocol == ProtoRFC2217 {
		src, prefix = contracts.SourceRFC2217, "rfc2217"
	}
	p := contracts.Principal{
		Name:     "anonymous",
		Source:   src,
		ClientID: fmt.Sprintf("%s-%d-%s", prefix, s.seq.Add(1), remote),
		Remote:   remote,
	}
	interactive := s.c.Interactive == nil || *s.c.Interactive
	sub, err := s.b.Attach(ctx, sid, p, 0, interactive)
	if err != nil {
		s.log.Warn("serial-over-ip: attach failed", "remote", remote, "err", err)
		return
	}
	c := &client{s: s, conn: conn, sid: sid, p: p, rfc: s.c.Protocol == ProtoRFC2217, lineMask: 0, modemMask: 0xFF}
	s.log.Info("serial-over-ip client attached", "session", sid, "client", p.ClientID)

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		defer cancel()
		defer conn.Close()
		c.writeLoop(sub.Frames())
	}()

	if c.rfc {
		c.rfcLoop(ctx)
	} else {
		c.rawLoop(ctx)
	}
	cancel()
	conn.Close()
	sub.Close()
	<-writerDone
	c.releaseLock()
	s.log.Info("serial-over-ip client detached", "session", sid, "client", p.ClientID)
}

func (c *client) write(b []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := c.conn.Write(b)
	return err
}

func (c *client) writeLoop(frames <-chan contracts.Frame) {
	var buf []byte
	for f := range frames {
		switch f.Dir {
		case contracts.DirRX:
			out := f.Data
			if c.rfc {
				buf = escape(buf[:0], f.Data)
				out = buf
			}
			if len(out) > 0 {
				if c.write(out) != nil {
					return
				}
			}
		case contracts.DirEvent:
			if f.Event != nil && f.Event.Type == contracts.EvClosed {
				return
			}
		}
	}
}

func (c *client) send(ctx context.Context, data []byte) {
	if len(data) == 0 {
		return
	}
	req := contracts.TXRequest{Data: append([]byte(nil), data...), Principal: c.p}
	if err := c.s.b.Send(ctx, c.sid, req); err != nil {
		c.s.log.Debug("serial-over-ip TX dropped", "client", c.p.ClientID, "err", err)
	}
}

func (c *client) rawLoop(ctx context.Context) {
	buf := make([]byte, readBuf)
	for {
		n, err := c.conn.Read(buf)
		if n > 0 {
			c.send(ctx, buf[:n])
		}
		if err != nil {
			return
		}
	}
}

// --- config lock -----------------------------------------------------------

// ensureLock acquires (or renews) the session configuration lock for this
// client and starts the heartbeat. It reports whether the lock is held.
func (c *client) ensureLock(ctx context.Context) bool {
	if _, err := c.s.b.AcquireConfigLock(ctx, c.sid, c.p, c.s.c.LockTTL); err != nil {
		c.s.log.Info("rfc2217 config change refused: lock not available", "client", c.p.ClientID, "err", err)
		return false
	}
	c.lockMu.Lock()
	defer c.lockMu.Unlock()
	if !c.lockHeld {
		c.lockHeld = true
		c.hbStop = make(chan struct{})
		go c.heartbeat(ctx, c.hbStop)
	}
	return true
}

func (c *client) heartbeat(ctx context.Context, stop chan struct{}) {
	iv := c.s.c.LockTTL / 3
	if iv <= 0 {
		iv = time.Second
	}
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return
		case <-t.C:
			if _, err := c.s.b.HeartbeatConfigLock(ctx, c.sid, c.p); err != nil {
				c.lockMu.Lock()
				if c.hbStop == stop {
					c.lockHeld = false
					c.hbStop = nil
				}
				c.lockMu.Unlock()
				return
			}
		}
	}
}

func (c *client) releaseLock() {
	c.lockMu.Lock()
	held := c.lockHeld
	if c.hbStop != nil {
		close(c.hbStop)
		c.hbStop = nil
	}
	c.lockHeld = false
	c.lockMu.Unlock()
	if held {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = c.s.b.ReleaseConfigLock(ctx, c.sid, c.p)
	}
}
