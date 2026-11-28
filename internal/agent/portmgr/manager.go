// Package portmgr owns every open serial/pty file descriptor of the host agent
// (ADR-001). Each port has exactly one owner: a reader goroutine that pumps RX
// into a bounded Ring and a single writer goroutine that applies TX in arrival
// order and echoes it into the same ring. Consumers subscribe to the ring with
// a cursor and can never block the reader.
package portmgr

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Conn is an open port device (serial tty, pty master, or a test fake).
type Conn interface {
	io.ReadWriteCloser
	Apply(contracts.SerialSettings) error
	SetLines(dtr, rts bool) error
	Lines() (contracts.ModemLines, error)
	Break(d time.Duration) error
}

// Resizer is implemented by pty connections.
type Resizer interface {
	Resize(cols, rows int) error
}

// Opener opens a device node with initial settings.
type Opener func(devNode string, s contracts.SerialSettings) (Conn, error)

// Resolver maps a persistent adapter key to its current device node. It is
// consulted on every (re)open, so a device that comes back under a different
// node name (ttyUSB0 -> ttyUSB1) is still found.
type Resolver func(key string) (devNode string, id contracts.AdapterIdentity, ok bool)

// Lister returns all currently discovered (present) adapters.
type Lister func() []contracts.PortInfo

// EventFunc receives agent-level port events (port.gone, port.back, ...).
type EventFunc func(typ, key string, data map[string]any)

var (
	ErrNotFound   = errors.New("portmgr: port not found")
	ErrNotOpen    = errors.New("portmgr: port not open")
	ErrNotPresent = errors.New("portmgr: device not present")
	ErrInvalid    = errors.New("portmgr: invalid argument")
)

// Options configures a Manager.
type Options struct {
	Opener       Opener
	Resolver     Resolver
	Lister       Lister
	OnEvent      EventFunc
	Logger       *slog.Logger
	RingSize     int           // default per-port ring bytes (DefaultRingSize)
	MaxRingSize  int           // upper bound for per-open ring_size requests (default 16 MiB)
	ReopenEvery  time.Duration // retry interval while a device is gone (default 1s)
	TXQueue      int           // bounded TX queue per port in messages (default 64)
	ReadBufSize  int           // read buffer (default 4096)
	MaxTXMessage int           // max bytes in one TX message (default 64 KiB)
}

// Manager owns all open ports.
type Manager struct {
	o     Options
	log   *slog.Logger
	mu    sync.Mutex
	ports map[string]*Port
	wg    sync.WaitGroup
}

// New returns a Manager.
func New(o Options) *Manager {
	if o.RingSize <= 0 {
		o.RingSize = DefaultRingSize
	}
	if o.MaxRingSize <= 0 {
		o.MaxRingSize = 16 << 20
	}
	if o.ReopenEvery <= 0 {
		o.ReopenEvery = time.Second
	}
	if o.TXQueue <= 0 {
		o.TXQueue = 64
	}
	if o.ReadBufSize <= 0 {
		o.ReadBufSize = 4096
	}
	if o.MaxTXMessage <= 0 {
		o.MaxTXMessage = 64 << 10
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Manager{o: o, log: o.Logger, ports: make(map[string]*Port)}
}

// Port is one owned device. Its ring and settings survive device
// disappearance; it is removed only by an explicit Close.
type Port struct {
	m       *Manager
	key     string
	reopen  bool // auto-reopen on reappearance (false for pty)
	ring    *Ring
	txq     chan []byte
	kick    chan struct{} // hotplug hint: try reopen now
	ctx     context.Context
	cancel  context.CancelFunc
	rxBytes atomic.Uint64
	txBytes atomic.Uint64
	stopped chan struct{}

	mu       sync.Mutex
	conn     Conn
	id       contracts.AdapterIdentity
	devNode  string
	settings contracts.SerialSettings
	present  bool
}

// Key returns the port key.
func (p *Port) Key() string { return p.key }

// Ring returns the port's ring.
func (p *Port) Ring() *Ring { return p.ring }

// Done is closed when the port has been closed and its goroutines exited.
func (p *Port) Done() <-chan struct{} { return p.stopped }

// ValidateSettings checks s for sanity.
func ValidateSettings(s contracts.SerialSettings) error {
	if s.Baud <= 0 || s.Baud > 20_000_000 {
		return fmt.Errorf("%w: baud %d", ErrInvalid, s.Baud)
	}
	if s.DataBits < 5 || s.DataBits > 8 {
		return fmt.Errorf("%w: data_bits %d", ErrInvalid, s.DataBits)
	}
	switch s.Parity {
	case contracts.ParityNone, contracts.ParityOdd, contracts.ParityEven, contracts.ParityMark, contracts.ParitySpace:
	default:
		return fmt.Errorf("%w: parity %q", ErrInvalid, s.Parity)
	}
	switch s.StopBits {
	case 1, 1.5, 2:
	default:
		return fmt.Errorf("%w: stop_bits %v", ErrInvalid, s.StopBits)
	}
	switch s.Flow {
	case contracts.FlowNone, contracts.FlowRTSCTS, contracts.FlowXONXOFF, contracts.FlowDTRDSR:
	default:
		return fmt.Errorf("%w: flow %q", ErrInvalid, s.Flow)
	}
	return nil
}

// normalize fills zero fields with defaults.
func normalize(s contracts.SerialSettings) contracts.SerialSettings {
	d := contracts.DefaultSerialSettings()
	if s.Baud == 0 {
		s.Baud = d.Baud
	}
	if s.DataBits == 0 {
		s.DataBits = d.DataBits
	}
	if s.Parity == "" {
		s.Parity = d.Parity
	}
	if s.StopBits == 0 {
		s.StopBits = d.StopBits
	}
	if s.Flow == "" {
		s.Flow = d.Flow
	}
	return s
}

// Open opens the serial port identified by key. Opening an already open port
// is idempotent and returns its current info (settings are not changed; use
// ApplySettings).
func (m *Manager) Open(key string, req contracts.PortOpenRequest) (contracts.PortInfo, error) {
	s := normalize(req.Settings)
	if err := ValidateSettings(s); err != nil {
		return contracts.PortInfo{}, err
	}
	if req.RingSize < 0 || req.RingSize > m.o.MaxRingSize {
		return contracts.PortInfo{}, fmt.Errorf("%w: ring_size %d (max %d)", ErrInvalid, req.RingSize, m.o.MaxRingSize)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.ports[key]; ok {
		return p.Info(), nil
	}
	if m.o.Resolver == nil || m.o.Opener == nil {
		return contracts.PortInfo{}, ErrNotFound
	}
	dev, id, ok := m.o.Resolver(key)
	if !ok {
		return contracts.PortInfo{}, fmt.Errorf("%w: %s", ErrNotFound, key)
	}
	c, err := m.o.Opener(dev, s)
	if err != nil {
		return contracts.PortInfo{}, fmt.Errorf("open %s: %w", dev, err)
	}
	ring := req.RingSize
	if ring == 0 {
		ring = m.o.RingSize
	}
	p := m.startLocked(key, id, dev, s, c, ring, true)
	m.log.Info("port opened", "key", key, "dev", dev, "baud", s.Baud)
	return p.Info(), nil
}

// Attach registers an already-open connection (e.g. a pty master) under key.
// It is not reopened when it fails.
func (m *Manager) Attach(key string, id contracts.AdapterIdentity, devNode string, c Conn, ringSize int) (*Port, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.ports[key]; ok {
		return nil, fmt.Errorf("%w: %s already exists", ErrInvalid, key)
	}
	if ringSize <= 0 {
		ringSize = m.o.RingSize
	}
	return m.startLocked(key, id, devNode, contracts.SerialSettings{}, c, ringSize, false), nil
}

func (m *Manager) startLocked(key string, id contracts.AdapterIdentity, dev string, s contracts.SerialSettings, c Conn, ring int, reopen bool) *Port {
	ctx, cancel := context.WithCancel(context.Background())
	p := &Port{
		m: m, key: key, reopen: reopen, ring: NewRing(ring),
		txq: make(chan []byte, m.o.TXQueue), kick: make(chan struct{}, 1),
		ctx: ctx, cancel: cancel, stopped: make(chan struct{}),
		conn: c, id: id, devNode: dev, settings: s, present: true,
	}
	if id.Key == "" {
		p.id.Key = key
	}
	m.ports[key] = p
	var wg sync.WaitGroup
	wg.Add(2)
	m.wg.Add(1)
	go func() { defer wg.Done(); p.readLoop() }()
	go func() { defer wg.Done(); p.writeLoop() }()
	go func() {
		wg.Wait()
		p.mu.Lock()
		if p.conn != nil {
			_ = p.conn.Close()
			p.conn = nil
		}
		p.mu.Unlock()
		p.ring.Close()
		close(p.stopped)
		m.wg.Done()
	}()
	return p
}

// Get returns an open port.
func (m *Manager) Get(key string) (*Port, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.ports[key]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNotOpen, key)
	}
	return p, nil
}

// Close closes the port and removes it (ring is discarded, subscribers get
// ErrClosed). It waits for the port goroutines to exit.
func (m *Manager) Close(key string) error {
	m.mu.Lock()
	p, ok := m.ports[key]
	if ok {
		delete(m.ports, key)
	}
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: %s", ErrNotOpen, key)
	}
	p.shutdown()
	<-p.stopped
	m.log.Info("port closed", "key", key)
	return nil
}

func (p *Port) shutdown() {
	p.cancel()
	p.mu.Lock()
	if p.conn != nil {
		_ = p.conn.Close() // unblocks Read/Write
	}
	p.mu.Unlock()
}

// CloseAll closes every port (graceful shutdown).
func (m *Manager) CloseAll() {
	m.mu.Lock()
	ps := make([]*Port, 0, len(m.ports))
	for k, p := range m.ports {
		ps = append(ps, p)
		delete(m.ports, k)
	}
	m.mu.Unlock()
	for _, p := range ps {
		p.shutdown()
	}
	m.wg.Wait()
}

// List returns all known ports: open ones plus discovered-but-closed adapters.
func (m *Manager) List() []contracts.PortInfo {
	byKey := map[string]contracts.PortInfo{}
	if m.o.Lister != nil {
		for _, pi := range m.o.Lister() {
			byKey[pi.Key] = pi
		}
	}
	m.mu.Lock()
	ps := make([]*Port, 0, len(m.ports))
	for _, p := range m.ports {
		ps = append(ps, p)
	}
	m.mu.Unlock()
	for _, p := range ps {
		byKey[p.key] = p.Info()
	}
	out := make([]contracts.PortInfo, 0, len(byKey))
	for _, v := range byKey {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// Kick hints that the device for key may have (re)appeared (hotplug).
func (m *Manager) Kick(key string) {
	m.mu.Lock()
	p := m.ports[key]
	m.mu.Unlock()
	if p != nil {
		select {
		case p.kick <- struct{}{}:
		default:
		}
	}
}

// KickAll hints every port (e.g. after a rescan).
func (m *Manager) KickAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.ports {
		select {
		case p.kick <- struct{}{}:
		default:
		}
	}
}

// Info returns a snapshot of the port.
func (p *Port) Info() contracts.PortInfo {
	p.mu.Lock()
	pi := contracts.PortInfo{
		Key: p.key, Identity: p.id, DevNode: p.devNode, Present: p.present, Open: true,
		Settings: p.settings,
	}
	c := p.conn
	p.mu.Unlock()
	if c != nil {
		if l, err := c.Lines(); err == nil {
			pi.Lines = l
		}
	}
	pi.TailSeq, pi.HeadSeq = p.ring.Bounds()
	pi.RXBytes = p.rxBytes.Load()
	pi.TXBytes = p.txBytes.Load()
	return pi
}

func (p *Port) current() (Conn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn == nil {
		return nil, ErrNotPresent
	}
	return p.conn, nil
}

// ApplySettings changes termios settings; they are remembered for reopen.
func (p *Port) ApplySettings(s contracts.SerialSettings) error {
	s = normalize(s)
	if err := ValidateSettings(s); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn != nil {
		if err := p.conn.Apply(s); err != nil {
			return err
		}
	}
	p.settings = s
	return nil
}

// SetLines sets DTR/RTS.
func (p *Port) SetLines(dtr, rts bool) error {
	c, err := p.current()
	if err != nil {
		return err
	}
	return c.SetLines(dtr, rts)
}

// Break sends BREAK for d.
func (p *Port) Break(d time.Duration) error {
	if d <= 0 || d > 10*time.Second {
		return fmt.Errorf("%w: break duration %v", ErrInvalid, d)
	}
	c, err := p.current()
	if err != nil {
		return err
	}
	return c.Break(d)
}

// Resize resizes a pty port.
func (p *Port) Resize(cols, rows int) error {
	c, err := p.current()
	if err != nil {
		return err
	}
	r, ok := c.(Resizer)
	if !ok {
		return fmt.Errorf("%w: port does not support resize", ErrInvalid)
	}
	return r.Resize(cols, rows)
}

// Send enqueues TX bytes. It blocks only while the bounded TX queue is full
// (backpressure on the sender, never on the RX reader) or until ctx is done.
func (p *Port) Send(ctx context.Context, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if len(data) > p.m.o.MaxTXMessage {
		return fmt.Errorf("%w: tx message %d bytes exceeds %d", ErrInvalid, len(data), p.m.o.MaxTXMessage)
	}
	if p.ctx.Err() != nil {
		return ErrClosed
	}
	b := make([]byte, len(data))
	copy(b, data)
	select {
	case p.txq <- b:
		return nil
	case <-p.ctx.Done():
		return ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *Port) writeLoop() {
	for {
		select {
		case <-p.ctx.Done():
			return
		case b := <-p.txq:
			c, err := p.current()
			if err != nil {
				p.m.log.Warn("tx dropped: device not present", "key", p.key, "bytes", len(b))
				continue
			}
			written := 0
			for written < len(b) {
				n, err := c.Write(b[written:])
				written += n
				if err != nil {
					break
				}
			}
			if written > 0 {
				p.txBytes.Add(uint64(written))
				p.ring.Append(contracts.AgentFrameTXEcho, b[:written])
			}
			if written < len(b) {
				p.m.log.Warn("tx short write", "key", p.key, "written", written, "want", len(b))
			}
		}
	}
}

func (p *Port) readLoop() {
	buf := make([]byte, p.m.o.ReadBufSize)
	for {
		c, err := p.current()
		if err == nil {
			for {
				n, rerr := c.Read(buf)
				if n > 0 {
					p.rxBytes.Add(uint64(n))
					p.ring.Append(contracts.AgentFrameRX, buf[:n])
				}
				if rerr != nil {
					err = rerr
					break
				}
			}
		}
		if p.ctx.Err() != nil {
			return
		}
		p.markGone(err)
		if !p.reopen || !p.waitReopen() {
			// pty or shutdown: park until closed.
			<-p.ctx.Done()
			return
		}
	}
}

func (p *Port) markGone(err error) {
	p.mu.Lock()
	if p.conn != nil {
		_ = p.conn.Close()
		p.conn = nil
	}
	wasPresent := p.present
	p.present = false
	p.mu.Unlock()
	if !wasPresent {
		return
	}
	reason := "device gone"
	if err != nil && !errors.Is(err, io.EOF) {
		reason = err.Error()
	}
	p.ring.Append(contracts.AgentFramePortGone, []byte(reason))
	p.m.log.Warn("port gone", "key", p.key, "reason", reason)
	if p.m.o.OnEvent != nil {
		p.m.o.OnEvent("port.gone", p.key, map[string]any{"reason": reason})
	}
}

// waitReopen retries opening the device (by key, via the resolver) until it
// succeeds (true) or the port is closed (false).
func (p *Port) waitReopen() bool {
	t := time.NewTicker(p.m.o.ReopenEvery)
	defer t.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return false
		case <-t.C:
		case <-p.kick:
		}
		dev, id, ok := p.m.o.Resolver(p.key)
		if !ok {
			continue
		}
		p.mu.Lock()
		s := p.settings
		p.mu.Unlock()
		c, err := p.m.o.Opener(dev, s)
		if err != nil {
			p.m.log.Debug("reopen failed", "key", p.key, "dev", dev, "err", err)
			continue
		}
		p.mu.Lock()
		if p.ctx.Err() != nil {
			p.mu.Unlock()
			_ = c.Close()
			return false
		}
		p.conn, p.devNode, p.present = c, dev, true
		if id.Key != "" {
			p.id = id
		}
		p.mu.Unlock()
		p.ring.Append(contracts.AgentFramePortBack, []byte(dev))
		p.m.log.Info("port back", "key", p.key, "dev", dev)
		if p.m.o.OnEvent != nil {
			p.m.o.OnEvent("port.back", p.key, map[string]any{"dev_node": dev})
		}
		return true
	}
}
