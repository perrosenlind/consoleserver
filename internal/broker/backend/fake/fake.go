// Package fake provides an in-memory backend.PortBackend that simulates the
// host agent: per-port bounded frame rings with seq numbers, resume-from-seq
// streams, gaps, port gone/back, agent outages and recorded TX/control calls.
// NewAgentHandler serves the same fake over the real agent HTTP/WebSocket API
// for client and end-to-end tests.
package fake

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/backend"
	"github.com/perrosenlind/consoleserver/internal/broker/wire"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// MaxFrames bounds each fake port's ring.
const MaxFrames = 4096

// StreamBuffer is each fake stream's channel capacity; a stream whose
// consumer falls further behind is disconnected (like a real agent would).
const StreamBuffer = 1024

// Port is one fake agent port.
type Port struct {
	Info     contracts.PortInfo
	frames   []wire.AgentFrame
	seq      uint64
	tx       []byte
	breaks   []time.Duration
	streams  map[*stream]struct{}
	resizeTo [2]int
}

// Backend is the fake agent. Safe for concurrent use.
type Backend struct {
	mu    sync.Mutex
	ports map[string]*Port
	down  bool
	ptyN  int
	opens int
	now   func() int64
	gen   int  // agent "process" generation; Restart increments it
	noEp  bool // streams report no epoch (legacy agent)
}

var _ backend.PortBackend = (*Backend)(nil)

// New returns an empty fake agent.
func New() *Backend {
	return &Backend{ports: map[string]*Port{}, now: func() int64 { return time.Now().UnixNano() }}
}

// AddPort registers a present, closed port.
func (b *Backend) AddPort(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ports[key] = &Port{Info: contracts.PortInfo{Key: key, Identity: contracts.AdapterIdentity{Key: key}, Present: true,
		Settings: contracts.DefaultSerialSettings()}, streams: map[*stream]struct{}{}}
}

func (b *Backend) port(key string) (*Port, error) {
	p, ok := b.ports[key]
	if !ok {
		return nil, contracts.Errf(contracts.ErrNotFound, "port not found: "+key)
	}
	return p, nil
}

func (b *Backend) push(p *Port, f wire.AgentFrame) {
	p.seq++
	f.Seq = p.seq
	if f.TS == 0 {
		f.TS = b.now()
	}
	p.frames = append(p.frames, f)
	if len(p.frames) > MaxFrames {
		p.frames = append(p.frames[:0:0], p.frames[len(p.frames)-MaxFrames:]...)
	}
	p.Info.HeadSeq = p.seq
	p.Info.TailSeq = p.frames[0].Seq
	for s := range p.streams {
		select {
		case s.ch <- f:
		default:
			s.kill()
			delete(p.streams, s)
		}
	}
}

// InjectRX appends device output to the port.
func (b *Backend) InjectRX(key string, data []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, err := b.port(key)
	if err != nil {
		return err
	}
	p.Info.RXBytes += uint64(len(data))
	b.push(p, wire.AgentFrame{Type: contracts.AgentFrameRX, Data: append([]byte(nil), data...)})
	return nil
}

// InjectGap appends an explicit agent gap frame.
func (b *Backend) InjectGap(key string, lost uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p, err := b.port(key); err == nil {
		b.push(p, wire.AgentFrame{Type: contracts.AgentFrameGap, Lost: lost})
	}
}

// Unplug simulates the adapter disappearing (PortGone frame).
func (b *Backend) Unplug(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p, err := b.port(key); err == nil {
		p.Info.Present = false
		b.push(p, wire.AgentFrame{Type: contracts.AgentFramePortGone})
	}
}

// Replug simulates the adapter returning (PortBack frame).
func (b *Backend) Replug(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p, err := b.port(key); err == nil {
		p.Info.Present = true
		b.push(p, wire.AgentFrame{Type: contracts.AgentFramePortBack})
	}
}

// SetDown simulates the agent being unreachable: existing streams are
// dropped and new Stream calls fail with unavailable while down.
func (b *Backend) SetDown(down bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.down = down
	if down {
		b.dropAllLocked()
	}
}

// DropStreams disconnects all streams (broker↔agent connection loss).
func (b *Backend) DropStreams() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.dropAllLocked()
}

func (b *Backend) dropAllLocked() {
	for _, p := range b.ports {
		for s := range p.streams {
			s.kill()
			delete(p.streams, s)
		}
	}
}

// Epoch returns the current fake ring epoch (changes on Restart).
func (b *Backend) Epoch() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.epochLocked()
}

func (b *Backend) epochLocked() string {
	if b.noEp {
		return ""
	}
	return fmt.Sprintf("fake-epoch-%d", b.gen)
}

// SetNoEpoch makes streams report no ring epoch (an agent predating
// X-CSD-Ring-Epoch).
func (b *Backend) SetNoEpoch(v bool) {
	b.mu.Lock()
	b.noEp = v
	b.mu.Unlock()
}

// Restart simulates an agent restart: all ports are closed, rings reset and
// the ring epoch changes.
func (b *Backend) Restart() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.gen++
	b.dropAllLocked()
	for k, p := range b.ports {
		if len(k) > 4 && k[:4] == "pty:" {
			delete(b.ports, k)
			continue
		}
		p.Info.Open = false
		p.frames = nil
		p.seq = 0
		p.Info.HeadSeq, p.Info.TailSeq = 0, 0
	}
}

// TX returns all TX bytes written to the port so far.
func (b *Backend) TX(key string) []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, err := b.port(key)
	if err != nil {
		return nil
	}
	return append([]byte(nil), p.tx...)
}

// Info returns the current PortInfo.
func (b *Backend) Info(key string) (contracts.PortInfo, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, err := b.port(key)
	if err != nil {
		return contracts.PortInfo{}, err
	}
	return p.Info, nil
}

// Breaks returns recorded BREAK durations.
func (b *Backend) Breaks(key string) []time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p, err := b.port(key); err == nil {
		return append([]time.Duration(nil), p.breaks...)
	}
	return nil
}

// PTYSize returns the last pty resize.
func (b *Backend) PTYSize(key string) (cols, rows int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p, err := b.port(key); err == nil {
		return p.resizeTo[0], p.resizeTo[1]
	}
	return 0, 0
}

// Opens returns how many OpenPort/OpenPTY calls succeeded.
func (b *Backend) Opens() int { b.mu.Lock(); defer b.mu.Unlock(); return b.opens }

// StreamCount returns the number of live streams on key.
func (b *Backend) StreamCount(key string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p, err := b.port(key); err == nil {
		return len(p.streams)
	}
	return 0
}

func (b *Backend) checkUp() error {
	if b.down {
		return contracts.Errf(contracts.ErrUnavailable, "agent down")
	}
	return nil
}

func (b *Backend) ListPorts(context.Context) ([]contracts.PortInfo, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkUp(); err != nil {
		return nil, err
	}
	var out []contracts.PortInfo
	for _, p := range b.ports {
		out = append(out, p.Info)
	}
	return out, nil
}

func (b *Backend) OpenPort(_ context.Context, key string, req contracts.PortOpenRequest) (contracts.PortInfo, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkUp(); err != nil {
		return contracts.PortInfo{}, err
	}
	p, err := b.port(key)
	if err != nil {
		return contracts.PortInfo{}, err
	}
	if !p.Info.Open && req.Settings.Baud != 0 {
		p.Info.Settings = req.Settings
	}
	p.Info.Open = true
	b.opens++
	return p.Info, nil
}

func (b *Backend) ClosePort(_ context.Context, key string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkUp(); err != nil {
		return err
	}
	p, err := b.port(key)
	if err != nil {
		return err
	}
	p.Info.Open = false
	for s := range p.streams {
		s.kill()
		delete(p.streams, s)
	}
	return nil
}

func (b *Backend) OpenPTY(_ context.Context, req contracts.PTYOpenRequest) (contracts.PortInfo, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkUp(); err != nil {
		return contracts.PortInfo{}, err
	}
	b.ptyN++
	key := fmt.Sprintf("pty:%d", b.ptyN)
	p := &Port{Info: contracts.PortInfo{Key: key, Present: true, Open: true}, streams: map[*stream]struct{}{}}
	p.resizeTo = [2]int{req.Cols, req.Rows}
	b.ports[key] = p
	b.opens++
	return p.Info, nil
}

func (b *Backend) ResizePTY(_ context.Context, key string, cols, rows int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, err := b.port(key)
	if err != nil {
		return err
	}
	p.resizeTo = [2]int{cols, rows}
	return nil
}

func (b *Backend) ApplySettings(_ context.Context, key string, s contracts.SerialSettings) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkUp(); err != nil {
		return err
	}
	p, err := b.port(key)
	if err != nil {
		return err
	}
	if s.Baud <= 0 || s.DataBits < 5 || s.DataBits > 8 {
		return contracts.Errf(contracts.ErrInvalid, "invalid settings")
	}
	p.Info.Settings = s
	return nil
}

func (b *Backend) SetLines(_ context.Context, key string, l contracts.ModemLines) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkUp(); err != nil {
		return err
	}
	p, err := b.port(key)
	if err != nil {
		return err
	}
	p.Info.Lines.DTR, p.Info.Lines.RTS = l.DTR, l.RTS
	return nil
}

func (b *Backend) SendBreak(_ context.Context, key string, d time.Duration) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkUp(); err != nil {
		return err
	}
	p, err := b.port(key)
	if err != nil {
		return err
	}
	p.breaks = append(p.breaks, d)
	return nil
}

// Stream replays retained frames with seq > fromSeq (with a gap frame first
// if fromSeq is older than the ring tail), then delivers live frames.
func (b *Backend) Stream(_ context.Context, key string, fromSeq uint64) (backend.PortStream, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkUp(); err != nil {
		return nil, err
	}
	p, err := b.port(key)
	if err != nil {
		return nil, err
	}
	if !p.Info.Open {
		return nil, contracts.Errf(contracts.ErrNotFound, "port not open: "+key)
	}
	s := &stream{b: b, key: key, ch: make(chan wire.AgentFrame, StreamBuffer+MaxFrames), dead: make(chan struct{}), epoch: b.epochLocked()}
	if fromSeq > p.seq && len(p.frames) > 0 {
		// Like the real agent: a cursor beyond the head (previous ring
		// epoch) starts at the tail.
		fromSeq = p.frames[0].Seq - 1
	}
	if len(p.frames) > 0 && fromSeq+1 < p.frames[0].Seq {
		s.ch <- wire.AgentFrame{Type: contracts.AgentFrameGap, Seq: 0, TS: b.now(), Lost: p.frames[0].Seq - fromSeq - 1}
	}
	for _, f := range p.frames {
		if f.Seq > fromSeq {
			s.ch <- f
		}
	}
	p.streams[s] = struct{}{}
	return s, nil
}

type stream struct {
	b     *Backend
	key   string
	ch    chan wire.AgentFrame
	dead  chan struct{}
	once  sync.Once
	epoch string
}

// Epoch implements backend.EpochStream.
func (s *stream) Epoch() string { return s.epoch }

func (s *stream) kill() { s.once.Do(func() { close(s.dead) }) }

func (s *stream) Recv(ctx context.Context) (wire.AgentFrame, error) {
	// Deliver buffered frames first, then report disconnect.
	select {
	case f := <-s.ch:
		return f, nil
	default:
	}
	select {
	case f := <-s.ch:
		return f, nil
	case <-s.dead:
		return wire.AgentFrame{}, contracts.Errf(contracts.ErrUnavailable, "stream closed")
	case <-ctx.Done():
		return wire.AgentFrame{}, ctx.Err()
	}
}

func (s *stream) Send(_ context.Context, data []byte) error {
	select {
	case <-s.dead:
		return contracts.Errf(contracts.ErrUnavailable, "stream closed")
	default:
	}
	s.b.mu.Lock()
	defer s.b.mu.Unlock()
	p, err := s.b.port(s.key)
	if err != nil {
		return err
	}
	p.tx = append(p.tx, data...)
	p.Info.TXBytes += uint64(len(data))
	s.b.push(p, wire.AgentFrame{Type: contracts.AgentFrameTXEcho, Data: append([]byte(nil), data...)})
	return nil
}

func (s *stream) Close() error {
	s.kill()
	s.b.mu.Lock()
	defer s.b.mu.Unlock()
	if p, ok := s.b.ports[s.key]; ok {
		delete(p.streams, s)
	}
	return nil
}

func timeDur(d contracts.Duration) time.Duration { return time.Duration(d) }
