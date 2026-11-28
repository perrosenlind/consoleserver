// Package syslogd is the host agent's Syslog receiver (§54): UDP and/or TCP
// listeners bound to the addresses of explicitly selected interfaces,
// RFC 3164 / RFC 5424 parsing, RFC 6587 TCP framing, and a bounded output
// channel feeding the event/trigger pipeline.
//
// Why it lives in the agent and not in csd-app: the standard Syslog port 514
// is privileged, and §46/§88 require binding to explicitly selected
// interfaces (service/lab networks) rather than 0.0.0.0. Resolving interface
// addresses and binding low ports needs host networking and privileges that
// application containers must not have. Receivers may instead use an
// unprivileged high port (e.g. 5514, configured on the sending equipment);
// the agent still performs the interface binding so behaviour is identical.
//
// Backpressure: received messages are delivered to Out() with a
// non-blocking send. When the consumer falls behind, messages are dropped
// and counted (global and per receiver) — a network flood can never block
// the agent or grow memory. A small fixed-size ring of recent messages
// backs the long-poll HTTP endpoint.
package syslogd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Defaults and limits.
const (
	Kind              = "syslog"
	DefaultPort       = 514
	DefaultHighPort   = 5514 // suggested unprivileged alternative
	DefaultMaxMessage = 8192
	MinMaxMessage     = 480 // RFC 5424 §6.1 minimum
	MaxMaxMessage     = 65535
	DefaultOutCap     = 1024
	DefaultRingSize   = 512
	DefaultMaxTCP     = 32 // concurrent TCP connections per receiver
	MaxReceivers      = 16
	MaxInterfaces     = 16
	tcpIdleTimeout    = 10 * time.Minute
)

// ReceiverConfig configures one receiver.
type ReceiverConfig struct {
	ID         string   `json:"id"`
	Interfaces []string `json:"interfaces"`
	// Port defaults to 514. Use a high port (e.g. 5514) to avoid binding a
	// privileged port.
	Port int  `json:"port,omitempty"`
	UDP  bool `json:"udp"`
	TCP  bool `json:"tcp"` // if neither UDP nor TCP is set, UDP is used
	// MaxMessage bounds one message in bytes (default 8192).
	MaxMessage int  `json:"max_message,omitempty"`
	Persistent bool `json:"persistent"`
}

func invalid(format string, a ...any) error {
	return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf(format, a...))
}

// Normalize applies defaults and validates the config.
func (c ReceiverConfig) Normalize() (ReceiverConfig, error) {
	if !sys.ValidID(c.ID) {
		return c, invalid("invalid receiver id %q", c.ID)
	}
	if len(c.Interfaces) == 0 {
		return c, invalid("at least one interface is required (explicit binding, never 0.0.0.0)")
	}
	if len(c.Interfaces) > MaxInterfaces {
		return c, invalid("at most %d interfaces", MaxInterfaces)
	}
	c.Interfaces = slices.Clone(c.Interfaces)
	for _, i := range c.Interfaces {
		if !sys.ValidIfaceName(i) {
			return c, invalid("invalid interface %q", i)
		}
	}
	slices.Sort(c.Interfaces)
	c.Interfaces = slices.Compact(c.Interfaces)
	if c.Port == 0 {
		c.Port = DefaultPort
	}
	if c.Port < 1 || c.Port > 65535 {
		return c, invalid("invalid port %d", c.Port)
	}
	if !c.UDP && !c.TCP {
		c.UDP = true
	}
	if c.MaxMessage == 0 {
		c.MaxMessage = DefaultMaxMessage
	}
	if c.MaxMessage < MinMaxMessage || c.MaxMessage > MaxMaxMessage {
		return c, invalid("max_message must be %d..%d", MinMaxMessage, MaxMaxMessage)
	}
	return c, nil
}

// Listener creates sockets. The default uses net.ListenConfig; tests
// substitute a loopback implementation.
type Listener interface {
	ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error)
	Listen(ctx context.Context, network, address string) (net.Listener, error)
}

// NetListener is the real Listener.
type NetListener struct{}

func (NetListener) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, network, address)
}

func (NetListener) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(ctx, network, address)
}

// ReceiverStats are per-receiver counters.
type ReceiverStats struct {
	Received     uint64 `json:"received"`
	Dropped      uint64 `json:"dropped"`  // output channel full
	Oversize     uint64 `json:"oversize"` // message larger than max_message
	Errors       uint64 `json:"errors"`   // read/framing errors
	TCPConns     int64  `json:"tcp_conns"`
	TCPRejected  uint64 `json:"tcp_rejected"` // connection limit reached
	LastReceived int64  `json:"last_received_ns,omitempty"`
}

type counters struct {
	received, dropped, oversize, errors, rejected atomic.Uint64
	conns, last                                   atomic.Int64
}

func (c *counters) snapshot() ReceiverStats {
	return ReceiverStats{Received: c.received.Load(), Dropped: c.dropped.Load(), Oversize: c.oversize.Load(),
		Errors: c.errors.Load(), TCPConns: c.conns.Load(), TCPRejected: c.rejected.Load(), LastReceived: c.last.Load()}
}

// Receiver states.
const (
	StateRunning = "running"
	StateStopped = "stopped"
	StateFailed  = "failed"
)

// ReceiverStatus is the externally visible receiver state.
type ReceiverStatus struct {
	Config ReceiverConfig `json:"config"`
	State  string         `json:"state"`
	Listen []string       `json:"listen,omitempty"` // "udp 192.0.2.1:514"
	Error  string         `json:"error,omitempty"`
	Stats  ReceiverStats  `json:"stats"`
}

type receiver struct {
	cfg     ReceiverConfig
	ctr     *counters
	state   string
	errMsg  string
	cancel  context.CancelFunc
	pcs     []net.PacketConn
	lns     []net.Listener
	listen  []string
	wg      sync.WaitGroup
	connsMu sync.Mutex
	conns   map[net.Conn]struct{}
}

// Options configures a Manager.
type Options struct {
	Netlink     sys.Netlink
	Store       *persist.Store // optional
	Clock       sys.Clock
	Listener    Listener
	OutCap      int // output channel capacity (default 1024)
	RingSize    int // recent-message ring (default 512)
	MaxTCPConns int // per receiver (default 32)
	Log         *slog.Logger
}

// Manager owns the receivers.
type Manager struct {
	opt Options
	out chan Message

	mu        sync.Mutex
	receivers map[string]*receiver

	ringMu  sync.Mutex
	ring    []Message
	head    int // next write index
	count   int
	seq     uint64
	notify  chan struct{}
	dropped atomic.Uint64
	total   atomic.Uint64
}

// NewManager returns a Manager with defaults applied.
func NewManager(o Options) *Manager {
	if o.Clock == nil {
		o.Clock = sys.RealClock{}
	}
	if o.Listener == nil {
		o.Listener = NetListener{}
	}
	if o.OutCap <= 0 {
		o.OutCap = DefaultOutCap
	}
	if o.RingSize <= 0 {
		o.RingSize = DefaultRingSize
	}
	if o.MaxTCPConns <= 0 {
		o.MaxTCPConns = DefaultMaxTCP
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &Manager{opt: o, out: make(chan Message, o.OutCap), receivers: map[string]*receiver{},
		ring: make([]Message, o.RingSize), notify: make(chan struct{})}
}

// Out delivers every received message (bounded; overflow is dropped and
// counted, see Stats).
func (m *Manager) Out() <-chan Message { return m.out }

func (m *Manager) deliver(r *receiver, msg Message) {
	m.ringMu.Lock()
	m.seq++
	msg.Seq = m.seq
	m.ring[m.head] = msg
	m.head = (m.head + 1) % len(m.ring)
	if m.count < len(m.ring) {
		m.count++
	}
	close(m.notify)
	m.notify = make(chan struct{})
	m.ringMu.Unlock()
	m.total.Add(1)
	r.ctr.received.Add(1)
	r.ctr.last.Store(msg.Received.UnixNano())
	select {
	case m.out <- msg:
	default:
		m.dropped.Add(1)
		r.ctr.dropped.Add(1)
	}
}

// addrsFor resolves the listen addresses of the configured interfaces.
func (m *Manager) addrsFor(cfg ReceiverConfig) ([]string, error) {
	var out []string
	for _, name := range cfg.Interfaces {
		if m.opt.Netlink == nil {
			return nil, contracts.Errf(contracts.ErrUnavailable, "no netlink")
		}
		l, err := m.opt.Netlink.LinkByName(name)
		if err != nil {
			return nil, contracts.Errf(contracts.ErrNotFound, fmt.Sprintf("interface %q: %v", name, err))
		}
		n := 0
		for _, p := range l.Addrs {
			a := p.Addr()
			if a.Is6() && a.IsLinkLocalUnicast() {
				a = a.WithZone(name)
			}
			out = append(out, netip.AddrPortFrom(a, uint16(cfg.Port)).String())
			n++
		}
		if n == 0 {
			return nil, invalid("interface %q has no address to bind", name)
		}
	}
	return out, nil
}

// start opens the sockets and launches the read loops.
func (m *Manager) start(r *receiver) error {
	addrs, err := m.addrsFor(r.cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.conns = map[net.Conn]struct{}{}
	r.listen = nil
	fail := func(err error) error {
		m.closeAll(r)
		r.state, r.errMsg = StateFailed, err.Error()
		return contracts.Errf(contracts.ErrUnavailable, "syslog receiver "+r.cfg.ID+": "+err.Error())
	}
	for _, a := range addrs {
		if r.cfg.UDP {
			pc, err := m.opt.Listener.ListenPacket(ctx, "udp", a)
			if err != nil {
				return fail(err)
			}
			r.pcs = append(r.pcs, pc)
			r.listen = append(r.listen, "udp "+pc.LocalAddr().String())
		}
		if r.cfg.TCP {
			ln, err := m.opt.Listener.Listen(ctx, "tcp", a)
			if err != nil {
				return fail(err)
			}
			r.lns = append(r.lns, ln)
			r.listen = append(r.listen, "tcp "+ln.Addr().String())
		}
	}
	for _, pc := range r.pcs {
		r.wg.Add(1)
		go m.serveUDP(r, pc)
	}
	for _, ln := range r.lns {
		r.wg.Add(1)
		go m.serveTCP(ctx, r, ln)
	}
	r.state, r.errMsg = StateRunning, ""
	m.opt.Log.Info("syslog receiver started", "id", r.cfg.ID, "listen", r.listen)
	return nil
}

func (m *Manager) closeAll(r *receiver) {
	if r.cancel != nil {
		r.cancel()
	}
	for _, pc := range r.pcs {
		_ = pc.Close()
	}
	for _, ln := range r.lns {
		_ = ln.Close()
	}
	r.connsMu.Lock()
	for c := range r.conns {
		_ = c.Close()
	}
	r.connsMu.Unlock()
	r.wg.Wait()
	r.pcs, r.lns = nil, nil
}

func (m *Manager) stop(r *receiver) {
	m.closeAll(r)
	r.state = StateStopped
	r.listen = nil
}

func (m *Manager) serveUDP(r *receiver, pc net.PacketConn) {
	defer r.wg.Done()
	buf := make([]byte, 65536)
	local := pc.LocalAddr().String()
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			r.ctr.errors.Add(1)
			continue
		}
		if n > r.cfg.MaxMessage {
			r.ctr.oversize.Add(1)
			continue
		}
		now := m.opt.Clock.Now().UTC()
		msg := Parse(buf[:n], now)
		msg.Received, msg.Receiver, msg.Transport, msg.Remote, msg.Local = now, r.cfg.ID, "udp", from.String(), local
		m.deliver(r, msg)
	}
}

func (m *Manager) serveTCP(ctx context.Context, r *receiver, ln net.Listener) {
	defer r.wg.Done()
	sem := make(chan struct{}, m.opt.MaxTCPConns)
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			r.ctr.errors.Add(1)
			select {
			case <-ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			r.ctr.rejected.Add(1)
			_ = c.Close()
			continue
		}
		r.connsMu.Lock()
		r.conns[c] = struct{}{}
		r.connsMu.Unlock()
		r.ctr.conns.Add(1)
		r.wg.Add(1)
		go func() {
			defer func() {
				r.connsMu.Lock()
				delete(r.conns, c)
				r.connsMu.Unlock()
				_ = c.Close()
				r.ctr.conns.Add(-1)
				<-sem
				r.wg.Done()
			}()
			m.handleConn(r, c, ln.Addr().String())
		}()
	}
}

func (m *Manager) handleConn(r *receiver, c net.Conn, local string) {
	br := bufio.NewReaderSize(c, 4096)
	remote := c.RemoteAddr().String()
	for {
		_ = c.SetReadDeadline(time.Now().Add(tcpIdleTimeout))
		frame, err := readFrame(br, r.cfg.MaxMessage)
		if errors.Is(err, errOversize) {
			r.ctr.oversize.Add(1)
			continue
		}
		if err != nil {
			if errors.Is(err, errBadFrame) {
				r.ctr.errors.Add(1)
			}
			return
		}
		if len(frame) == 0 || (len(frame) == 1 && frame[0] == '\n') {
			continue
		}
		now := m.opt.Clock.Now().UTC()
		msg := Parse(frame, now)
		msg.Received, msg.Receiver, msg.Transport, msg.Remote, msg.Local = now, r.cfg.ID, "tcp", remote, local
		m.deliver(r, msg)
	}
}

func (m *Manager) status(r *receiver) ReceiverStatus {
	return ReceiverStatus{Config: r.cfg, State: r.state, Listen: slices.Clone(r.listen), Error: r.errMsg, Stats: r.ctr.snapshot()}
}

func notFound(id string) error {
	return contracts.Errf(contracts.ErrNotFound, "syslog receiver "+strconv.Quote(id)+" not found")
}

type stored struct {
	Config  ReceiverConfig `json:"config"`
	Enabled bool           `json:"enabled"`
}

func (m *Manager) save(cfg ReceiverConfig, enabled bool) error {
	if m.opt.Store == nil {
		return nil
	}
	return m.opt.Store.Put(Kind, cfg.ID, cfg.Persistent, stored{Config: cfg, Enabled: enabled})
}

// Put creates or replaces a receiver and starts it.
func (m *Manager) Put(cfg ReceiverConfig) (ReceiverStatus, error) {
	return m.put(cfg, true)
}

func (m *Manager) put(cfg ReceiverConfig, enabled bool) (ReceiverStatus, error) {
	cfg, err := cfg.Normalize()
	if err != nil {
		return ReceiverStatus{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	old, exists := m.receivers[cfg.ID]
	if !exists && len(m.receivers) >= MaxReceivers {
		return ReceiverStatus{}, contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("at most %d syslog receivers", MaxReceivers))
	}
	if exists {
		m.stop(old)
	}
	r := &receiver{cfg: cfg, ctr: &counters{}, state: StateStopped}
	if exists {
		r.ctr = old.ctr
	}
	m.receivers[cfg.ID] = r
	if err := m.save(cfg, enabled); err != nil {
		return ReceiverStatus{}, err
	}
	if enabled {
		if err := m.start(r); err != nil {
			return m.status(r), err
		}
	}
	return m.status(r), nil
}

// Get returns one receiver.
func (m *Manager) Get(id string) (ReceiverStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.receivers[id]
	if !ok {
		return ReceiverStatus{}, notFound(id)
	}
	return m.status(r), nil
}

// List returns all receivers sorted by id.
func (m *Manager) List() []ReceiverStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ReceiverStatus, 0, len(m.receivers))
	for _, r := range m.receivers {
		out = append(out, m.status(r))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Config.ID < out[j].Config.ID })
	return out
}

// Start (re)starts a stopped receiver.
func (m *Manager) Start(id string) (ReceiverStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.receivers[id]
	if !ok {
		return ReceiverStatus{}, notFound(id)
	}
	if r.state == StateRunning {
		return m.status(r), nil
	}
	if err := m.save(r.cfg, true); err != nil {
		return ReceiverStatus{}, err
	}
	err := m.start(r)
	return m.status(r), err
}

// Stop stops a receiver but keeps its config.
func (m *Manager) Stop(id string) (ReceiverStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.receivers[id]
	if !ok {
		return ReceiverStatus{}, notFound(id)
	}
	m.stop(r)
	if err := m.save(r.cfg, false); err != nil {
		return m.status(r), err
	}
	return m.status(r), nil
}

// Delete stops and removes a receiver.
func (m *Manager) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.receivers[id]
	if !ok {
		return notFound(id)
	}
	m.stop(r)
	delete(m.receivers, id)
	if m.opt.Store != nil {
		return m.opt.Store.Delete(Kind, id)
	}
	return nil
}

// Close stops every receiver (agent shutdown); stored specs are kept.
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.receivers {
		m.stop(r)
	}
}

// Stats are global receiver statistics.
type Stats struct {
	Received   uint64                   `json:"received"`
	DroppedOut uint64                   `json:"dropped_out"` // output channel full
	OutLen     int                      `json:"out_len"`
	OutCap     int                      `json:"out_cap"`
	RingSize   int                      `json:"ring_size"`
	LastSeq    uint64                   `json:"last_seq"`
	Receivers  map[string]ReceiverStats `json:"receivers"`
}

// Stats returns a snapshot.
func (m *Manager) Stats() Stats {
	st := Stats{Received: m.total.Load(), DroppedOut: m.dropped.Load(), OutLen: len(m.out), OutCap: cap(m.out),
		RingSize: len(m.ring), Receivers: map[string]ReceiverStats{}}
	m.ringMu.Lock()
	st.LastSeq = m.seq
	m.ringMu.Unlock()
	m.mu.Lock()
	for id, r := range m.receivers {
		st.Receivers[id] = r.ctr.snapshot()
	}
	m.mu.Unlock()
	return st
}

// MessagePage is the result of Messages.
type MessagePage struct {
	Items   []Message `json:"items"`
	NextSeq uint64    `json:"next_seq"` // pass as since= for the next poll
	// Missed counts messages newer than since that already left the ring.
	Missed uint64 `json:"missed,omitempty"`
}

func (m *Manager) collect(since uint64, limit int) (MessagePage, chan struct{}) {
	m.ringMu.Lock()
	defer m.ringMu.Unlock()
	p := MessagePage{Items: []Message{}, NextSeq: since}
	if since > m.seq {
		// Client cursor from a previous agent run: restart from the ring tail.
		since = 0
		p.NextSeq = 0
	}
	oldest := m.seq - uint64(m.count) + 1
	if m.count > 0 && since+1 < oldest {
		p.Missed = oldest - since - 1
	}
	start := (m.head - m.count + len(m.ring)) % len(m.ring)
	for i := 0; i < m.count && len(p.Items) < limit; i++ {
		msg := m.ring[(start+i)%len(m.ring)]
		if msg.Seq > since {
			p.Items = append(p.Items, msg)
			p.NextSeq = msg.Seq
		}
	}
	return p, m.notify
}

// Messages returns up to limit ring messages with seq > since, waiting up
// to wait for new ones when none are available (long-poll).
func (m *Manager) Messages(ctx context.Context, since uint64, limit int, wait time.Duration) MessagePage {
	if limit <= 0 || limit > len(m.ring) {
		limit = len(m.ring)
	}
	p, ch := m.collect(since, limit)
	if len(p.Items) > 0 || wait <= 0 {
		return p
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ch:
	case <-t.C:
	case <-ctx.Done():
	}
	p, _ = m.collect(since, limit)
	return p
}

// Restorer returns the persist.Restorer: persistent receivers are
// re-created, and started if they were enabled. Sockets never outlive the
// process, so Cleanup has nothing to undo.
func (m *Manager) Restorer() persist.Restorer {
	return persist.RestorerFuncs{
		RestoreFn: func(_ context.Context, sp persist.Spec) error {
			var s stored
			if err := jsonUnmarshal(sp.Config, &s); err != nil {
				return err
			}
			_, err := m.put(s.Config, s.Enabled)
			return err
		},
	}
}
