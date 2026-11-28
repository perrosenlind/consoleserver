package transfer

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Credential is a resolved secret. It must never be logged or serialized:
// String and GoString redact it and it has no JSON tags.
type Credential struct {
	Username   string
	Password   string
	PrivateKey []byte // PEM (OpenSSH or PKCS#8)
	Passphrase string // for PrivateKey
}

func (Credential) String() string   { return "Credential{redacted}" }
func (Credential) GoString() string { return "Credential{redacted}" }

// CredentialProvider resolves a secret reference (vault id) to a
// Credential. Implemented by the secrets vault service.
type CredentialProvider interface {
	Credential(ctx context.Context, ref string) (Credential, error)
}

// CredentialFunc adapts a function to CredentialProvider.
type CredentialFunc func(ctx context.Context, ref string) (Credential, error)

func (f CredentialFunc) Credential(ctx context.Context, ref string) (Credential, error) {
	return f(ctx, ref)
}

// StaticCredentials is a map-backed CredentialProvider (tests, bootstrap).
type StaticCredentials map[string]Credential

func (s StaticCredentials) Credential(_ context.Context, ref string) (Credential, error) {
	c, ok := s[ref]
	if !ok {
		return Credential{}, contracts.Errf(contracts.ErrNotFound, "credential not found")
	}
	return c, nil
}

// secureEqual compares secrets in constant time.
func secureEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// Progress is a live byte counter shared between a transfer and observers.
type Progress struct {
	done  atomic.Int64
	total atomic.Int64 // -1 unknown
}

// NewProgress returns a Progress with unknown total.
func NewProgress() *Progress {
	p := &Progress{}
	p.total.Store(-1)
	return p
}

func (p *Progress) Add(n int64)            { p.done.Add(n) }
func (p *Progress) SetTotal(n int64)       { p.total.Store(n) }
func (p *Progress) Done() int64            { return p.done.Load() }
func (p *Progress) Total() int64           { return p.total.Load() }
func (p *Progress) Snapshot() (d, t int64) { return p.Done(), p.Total() }

// Limiter is a token-bucket throughput limiter (bytes/second). A nil
// *Limiter does not limit.
type Limiter struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
	now    func() time.Time
	sleep  func(context.Context, time.Duration) error
}

// NewLimiter returns a limiter for bps bytes/second, or nil if bps <= 0.
func NewLimiter(bps int64) *Limiter {
	if bps <= 0 {
		return nil
	}
	burst := float64(bps) / 4
	if burst < 1024 {
		burst = 1024
	}
	return &Limiter{rate: float64(bps), burst: burst, tokens: burst, now: time.Now, sleep: sleepCtx}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Wait blocks until n bytes may be transferred.
func (l *Limiter) Wait(ctx context.Context, n int) error {
	if l == nil || n <= 0 {
		return nil
	}
	need := float64(n)
	for need > 0 {
		l.mu.Lock()
		now := l.now()
		if !l.last.IsZero() {
			l.tokens += now.Sub(l.last).Seconds() * l.rate
			if l.tokens > l.burst {
				l.tokens = l.burst
			}
		}
		l.last = now
		take := need
		if take > l.burst {
			take = l.burst
		}
		var wait time.Duration
		if l.tokens >= take {
			l.tokens -= take
			need -= take
		} else {
			wait = time.Duration((take - l.tokens) / l.rate * float64(time.Second))
		}
		l.mu.Unlock()
		if wait > 0 {
			if err := l.sleep(ctx, wait); err != nil {
				return err
			}
		}
	}
	return nil
}

// meterReader applies cancellation, rate limiting and progress to a reader.
type meterReader struct {
	ctx  context.Context
	r    io.Reader
	lim  *Limiter
	prog *Progress
}

func (m *meterReader) Read(p []byte) (int, error) {
	if err := m.ctx.Err(); err != nil {
		return 0, err
	}
	if m.lim != nil && len(p) > 32<<10 {
		p = p[:32<<10]
	}
	n, err := m.r.Read(p)
	if n > 0 {
		if m.prog != nil {
			m.prog.Add(int64(n))
		}
		if werr := m.lim.Wait(m.ctx, n); werr != nil {
			return n, werr
		}
	}
	return n, err
}

// meterWriter is the io.Writer counterpart of meterReader.
type meterWriter struct {
	ctx  context.Context
	w    io.Writer
	lim  *Limiter
	prog *Progress
}

func (m *meterWriter) Write(p []byte) (int, error) {
	if err := m.ctx.Err(); err != nil {
		return 0, err
	}
	if err := m.lim.Wait(m.ctx, len(p)); err != nil {
		return 0, err
	}
	n, err := m.w.Write(p)
	if m.prog != nil {
		m.prog.Add(int64(n))
	}
	return n, err
}

// idleConn extends a deadline on every Read/Write so a stalled peer fails
// after idle instead of hanging forever.
type idleConn struct {
	net.Conn
	idle time.Duration
}

func (c *idleConn) Read(p []byte) (int, error) {
	if c.idle > 0 {
		_ = c.Conn.SetDeadline(time.Now().Add(c.idle))
	}
	return c.Conn.Read(p)
}

func (c *idleConn) Write(p []byte) (int, error) {
	if c.idle > 0 {
		_ = c.Conn.SetDeadline(time.Now().Add(c.idle))
	}
	return c.Conn.Write(p)
}

// Quota bounds the bytes accepted by a server during one run.
type Quota struct {
	limit int64 // <= 0 unlimited
	used  atomic.Int64
}

// NewQuota returns a quota of limit bytes (<= 0 = unlimited).
func NewQuota(limit int64) *Quota { return &Quota{limit: limit} }

var errQuota = contracts.Errf(contracts.ErrResourceLimit, "upload quota exceeded")
var errFileTooLarge = contracts.Errf(contracts.ErrResourceLimit, "file exceeds maximum size")

// Reserve accounts n bytes, failing if the quota would be exceeded.
func (q *Quota) Reserve(n int64) error {
	if q == nil || q.limit <= 0 {
		if q != nil {
			q.used.Add(n)
		}
		return nil
	}
	if q.used.Add(n) > q.limit {
		q.used.Add(-n)
		return errQuota
	}
	return nil
}

// Used returns the bytes accounted so far.
func (q *Quota) Used() int64 {
	if q == nil {
		return 0
	}
	return q.used.Load()
}

// quotaWriter enforces a per-file max size and the service quota.
type quotaWriter struct {
	w       io.Writer
	q       *Quota
	max     int64
	written int64
}

func (w *quotaWriter) Write(p []byte) (int, error) {
	if w.max > 0 && w.written+int64(len(p)) > w.max {
		return 0, errFileTooLarge
	}
	if err := w.q.Reserve(int64(len(p))); err != nil {
		return 0, err
	}
	n, err := w.w.Write(p)
	w.written += int64(n)
	if n < len(p) {
		w.q.Reserve(int64(n - len(p))) // give back the unwritten part
	}
	return n, err
}

// bindHint augments EACCES errors on privileged ports with a hint.
func bindHint(addr string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		if _, p, e := net.SplitHostPort(addr); e == nil {
			var port int
			fmt.Sscanf(p, "%d", &port)
			if port > 0 && port < 1024 {
				return &contracts.Error{Code: contracts.ErrForbidden,
					Message: fmt.Sprintf("binding %s requires CAP_NET_BIND_SERVICE (or use a port >= 1024): %v", addr, err)}
			}
		}
	}
	return &contracts.Error{Code: contracts.ErrUnavailable, Message: fmt.Sprintf("bind %s: %v", addr, err)}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
