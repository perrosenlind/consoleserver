package bauddetect

import (
	"context"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// BrokerPort is a Port over a broker session (contracts.Broker): settings
// go through ApplySettings (which requires the caller's config lock) and
// received data comes from a non-interactive attachment.
type BrokerPort struct {
	b    contracts.Broker
	id   string
	p    contracts.Principal
	ctx  context.Context // detached from cancellation; used for settings and TX
	sub  contracts.Subscription
	max  int
	once sync.Once
}

// NewBrokerPort attaches to session id as p. Close releases the attachment.
func NewBrokerPort(ctx context.Context, b contracts.Broker, id string, p contracts.Principal) (*BrokerPort, error) {
	sub, err := b.Attach(ctx, id, p, 0, false)
	if err != nil {
		return nil, err
	}
	return &BrokerPort{b: b, id: id, p: p, ctx: context.WithoutCancel(ctx), sub: sub, max: 64 << 10}, nil
}

// drain discards frames already queued (bytes received at the old rate).
func (bp *BrokerPort) drain() {
	for {
		select {
		case _, ok := <-bp.sub.Frames():
			if !ok {
				return
			}
		default:
			return
		}
	}
}

// ApplySettings implements Port. It is bounded by restoreTimeout and is not
// tied to the caller's cancellation, so a restore after cancel still runs.
func (bp *BrokerPort) ApplySettings(s contracts.SerialSettings) error {
	ctx, cancel := context.WithTimeout(bp.ctx, restoreTimeout)
	defer cancel()
	bp.drain()
	err := bp.b.ApplySettings(ctx, bp.id, s, bp.p)
	bp.drain()
	return err
}

// Read implements Port: it collects RX bytes for d (at most 64 KiB).
func (bp *BrokerPort) Read(ctx context.Context, d time.Duration) []byte {
	t := time.NewTimer(d)
	defer t.Stop()
	var out []byte
	for {
		select {
		case <-ctx.Done():
			return out
		case <-t.C:
			return out
		case f, ok := <-bp.sub.Frames():
			if !ok {
				return out
			}
			if f.Dir == contracts.DirRX && len(out) < bp.max {
				room := bp.max - len(out)
				if len(f.Data) < room {
					room = len(f.Data)
				}
				out = append(out, f.Data[:room]...)
			}
		}
	}
}

// SendCR implements Prober. It is subject to the session's TX mode and risk
// pipeline like any other input.
func (bp *BrokerPort) SendCR() error {
	ctx, cancel := context.WithTimeout(bp.ctx, restoreTimeout)
	defer cancel()
	return bp.b.Send(ctx, bp.id, contracts.TXRequest{Data: []byte("\r"), Principal: bp.p})
}

// Close detaches from the session.
func (bp *BrokerPort) Close() error {
	var err error
	bp.once.Do(func() { err = bp.sub.Close() })
	return err
}

// Opener prepares a Port for a detection target (an adapter or session id).
//
// Open MUST acquire the configuration lock for the target's session and
// keep it for the lifetime of the returned Port; release gives it back
// (and must be safe to call once after any outcome). It also returns the
// settings currently applied, which Detect restores.
type Opener interface {
	Open(ctx context.Context, target string, p contracts.Principal) (port Port, original contracts.SerialSettings, release func(), err error)
}

// BrokerOpener is an Opener over contracts.Broker. It acquires the config
// lock, heartbeats it every TTL/3 while detection runs, and releases it.
type BrokerOpener struct {
	Broker contracts.Broker
	// Resolve maps a target (e.g. adapter id) to its session id and the
	// settings currently applied (from the adapter record).
	Resolve func(ctx context.Context, target string) (sessionID string, current contracts.SerialSettings, err error)
	LockTTL time.Duration // default 30s
}

// Open implements Opener.
func (o BrokerOpener) Open(ctx context.Context, target string, p contracts.Principal) (Port, contracts.SerialSettings, func(), error) {
	sid, cur, err := o.Resolve(ctx, target)
	if err != nil {
		return nil, cur, nil, err
	}
	ttl := o.LockTTL
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	if _, err := o.Broker.AcquireConfigLock(ctx, sid, p, ttl); err != nil {
		return nil, cur, nil, err
	}
	bg := context.WithoutCancel(ctx)
	unlock := func() {
		c, cancel := context.WithTimeout(bg, restoreTimeout)
		defer cancel()
		_ = o.Broker.ReleaseConfigLock(c, sid, p)
	}
	port, err := NewBrokerPort(ctx, o.Broker, sid, p)
	if err != nil {
		unlock()
		return nil, cur, nil, err
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(ttl / 3)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				c, cancel := context.WithTimeout(bg, restoreTimeout)
				_, _ = o.Broker.HeartbeatConfigLock(c, sid, p)
				cancel()
			}
		}
	}()
	var once sync.Once
	release := func() {
		once.Do(func() {
			close(stop)
			<-done
			_ = port.Close()
			unlock()
		})
	}
	return port, cur, release, nil
}
