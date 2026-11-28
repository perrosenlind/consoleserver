package configmgmt

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// DefaultMaxCapture is the hard cap on raw captured output (16 MiB).
const DefaultMaxCapture int64 = 16 << 20

// maxTail bounds the in-memory window used for prompt/echo/error matching.
const maxTail = 64 << 10

// Pacing controls line-paced sending (slow serial consoles need it).
type Pacing struct {
	// LineDelay is the pause after each line has been acknowledged.
	LineDelay contracts.Duration `json:"line_delay,omitempty"`
	// ChunkSize > 0 splits each line into chunks of this many bytes with
	// CharDelay between them (for consoles without flow control).
	ChunkSize int                `json:"chunk_size,omitempty"`
	CharDelay contracts.Duration `json:"char_delay,omitempty"`
	// LineTimeout bounds waiting for echo/prompt after each line.
	LineTimeout contracts.Duration `json:"line_timeout,omitempty"`
}

func (p Pacing) withDefaults(kind contracts.SessionKind) Pacing {
	if p.LineTimeout <= 0 {
		p.LineTimeout = contracts.Duration(20 * time.Second)
	}
	if p.LineDelay <= 0 && kind == contracts.KindSerial {
		p.LineDelay = contracts.Duration(20 * time.Millisecond)
	}
	return p
}

func terr(code contracts.ErrorCode, format string, a ...any) *contracts.Error {
	return contracts.Errf(code, fmt.Sprintf(format, a...))
}

// terminal drives one broker session: it consumes RX frames from an
// attachment (TX echo frames are ignored) and sends input through the broker.
type terminal struct {
	b    contracts.Broker
	sid  string
	p    contracts.Principal
	sub  contracts.Subscription
	proc *compiled
	now  func() time.Time
	pace Pacing

	tail []byte // raw RX since the last mark, bounded by maxTail

	// capture sink
	sink    io.Writer
	sinkN   int64
	sinkMax int64

	lost    bool   // a gap or device loss happened while capturing
	lostMsg string // why
	closed  bool
}

func openTerminal(ctx context.Context, b contracts.Broker, sid string, p contracts.Principal, proc *compiled, pace Pacing) (*terminal, error) {
	sub, err := b.Attach(ctx, sid, p, 0, true)
	if err != nil {
		return nil, wrapErr(contracts.ErrUnavailable, "attach session "+sid, err)
	}
	return &terminal{b: b, sid: sid, p: p, sub: sub, proc: proc, now: time.Now, pace: pace}, nil
}

func (t *terminal) Close() error { return t.sub.Close() }

// mark discards buffered output so the next wait only sees new output.
func (t *terminal) mark() { t.tail = t.tail[:0] }

// output returns the normalized output since the last mark.
func (t *terminal) output() string {
	lines := strings.Split(string(t.tail), "\n")
	for i, l := range lines {
		lines[i] = CleanLine(l)
	}
	return strings.Join(lines, "\n")
}

// lastLine returns the normalized text after the last newline.
func (t *terminal) lastLine() string {
	i := bytes.LastIndexByte(t.tail, '\n')
	return CleanLine(string(t.tail[i+1:]))
}

func (t *terminal) send(ctx context.Context, data string) error {
	err := t.b.Send(ctx, t.sid, contracts.TXRequest{Data: []byte(data), Principal: t.p})
	if err != nil {
		return wrapErr(contracts.ErrUnavailable, "send", err)
	}
	return nil
}

// sendLine sends text plus the line ending, chunked per Pacing.
func (t *terminal) sendLine(ctx context.Context, text string) error {
	return t.sendRaw(ctx, text+t.proc.LineEnding)
}

func (t *terminal) sendRaw(ctx context.Context, data string) error {
	cs := t.pace.ChunkSize
	if cs <= 0 || len(data) <= cs {
		return t.send(ctx, data)
	}
	for i := 0; i < len(data); i += cs {
		j := min(i+cs, len(data))
		if err := t.send(ctx, data[i:j]); err != nil {
			return err
		}
		if j < len(data) && t.pace.CharDelay > 0 {
			if err := sleepCtx(ctx, time.Duration(t.pace.CharDelay)); err != nil {
				return err
			}
		}
	}
	return nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-tm.C:
		return nil
	}
}

// ingest processes one frame. It returns true if RX data arrived.
func (t *terminal) ingest(f contracts.Frame) (bool, error) {
	switch f.Dir {
	case contracts.DirRX:
		if len(f.Data) == 0 {
			return false, nil
		}
		if t.sink != nil {
			if t.sinkN+int64(len(f.Data)) > t.sinkMax {
				return true, terr(contracts.ErrResourceLimit, "captured output exceeds %d bytes", t.sinkMax)
			}
			if _, err := t.sink.Write(f.Data); err != nil {
				return true, wrapErr(contracts.ErrInternal, "write capture", err)
			}
			t.sinkN += int64(len(f.Data))
		}
		t.tail = append(t.tail, f.Data...)
		if len(t.tail) > maxTail {
			// Keep the newest half, cut at a line boundary when possible.
			cut := len(t.tail) - maxTail/2
			if i := bytes.IndexByte(t.tail[cut:], '\n'); i >= 0 {
				cut += i + 1
			}
			t.tail = append(t.tail[:0], t.tail[cut:]...)
		}
		return true, nil
	case contracts.DirEvent:
		if f.Event == nil {
			return false, nil
		}
		switch f.Event.Type {
		case contracts.EvGap:
			t.lost, t.lostMsg = true, fmt.Sprintf("session output gap: %d frames lost", f.Event.Count)
		case contracts.EvDeviceGone:
			t.lost, t.lostMsg = true, "device disconnected"
			return false, terr(contracts.ErrUnavailable, "device disconnected during operation")
		case contracts.EvClosed:
			t.closed = true
			return false, terr(contracts.ErrUnavailable, "session closed during operation")
		}
	}
	// DirTX frames are the broker's copy of our own input: never treat them
	// as device output.
	return false, nil
}

// handleInteractive answers pager and confirm prompts on the last line.
func (t *terminal) handleInteractive(ctx context.Context) (bool, error) {
	last := t.lastLine()
	if last == "" {
		return false, nil
	}
	if t.proc.pager != nil && t.proc.pager.MatchString(last) {
		// Drop the tail so the same pager prompt is not answered twice.
		t.tail = t.tail[:0]
		return true, t.sendRaw(ctx, t.proc.PagerResponse)
	}
	for _, c := range t.proc.confirms {
		if c.re.MatchString(last) {
			t.tail = append(t.tail, '\n') // consume the question
			return true, t.sendRaw(ctx, c.resp)
		}
	}
	return false, nil
}

// waitOpts configures wait.
type waitOpts struct {
	timeout time.Duration // overall
	idle    time.Duration // max silence (0 = timeout only)
	settle  time.Duration // quiet period required after cond holds
	cond    func() bool
	what    string
}

// wait consumes frames until cond holds (and stays quiet for settle).
func (t *terminal) wait(ctx context.Context, o waitOpts) error {
	deadline := time.NewTimer(o.timeout)
	defer deadline.Stop()
	var idle <-chan time.Time
	var idleT *time.Timer
	if o.idle > 0 {
		idleT = time.NewTimer(o.idle)
		defer idleT.Stop()
		idle = idleT.C
	}
	var settleC <-chan time.Time
	var settleT *time.Timer
	defer func() {
		if settleT != nil {
			settleT.Stop()
		}
	}()
	check := func() {
		if o.cond() {
			if o.settle <= 0 {
				settleC = closedTimeChan
				return
			}
			if settleT == nil {
				settleT = time.NewTimer(o.settle)
			} else {
				settleT.Reset(o.settle)
			}
			settleC = settleT.C
		} else {
			settleC = nil
		}
	}
	check()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return terr(contracts.ErrUnavailable, "timeout after %s waiting for %s (last output %q)", o.timeout, o.what, truncate(t.lastLine(), 80))
		case <-idle:
			return terr(contracts.ErrUnavailable, "no output for %s waiting for %s", o.idle, o.what)
		case <-settleC:
			return nil
		case f, ok := <-t.sub.Frames():
			if !ok {
				return terr(contracts.ErrUnavailable, "session stream ended")
			}
			rx, err := t.ingest(f)
			if err != nil {
				return err
			}
			if !rx {
				continue
			}
			if idleT != nil {
				if !idleT.Stop() {
					select {
					case <-idleT.C:
					default:
					}
				}
				idleT.Reset(o.idle)
			}
			if answered, err := t.handleInteractive(ctx); err != nil {
				return err
			} else if answered {
				settleC = nil
				continue
			}
			check()
		}
	}
}

var closedTimeChan = func() <-chan time.Time {
	c := make(chan time.Time)
	close(c)
	return c
}()

func (t *terminal) atPrompt() bool { return t.proc.prompt.MatchString(t.lastLine()) }

func (t *terminal) waitPrompt(ctx context.Context, timeout time.Duration) error {
	return t.wait(ctx, waitOpts{timeout: timeout, cond: t.atPrompt, what: "prompt"})
}

// detectPrompt wakes the console and waits for a prompt, retrying.
func (t *terminal) detectPrompt(ctx context.Context, timeout time.Duration) error {
	var err error
	per := timeout / 3
	if per <= 0 {
		per = timeout
	}
	for i := 0; i < 3; i++ {
		t.mark()
		if err = t.send(ctx, t.proc.LineEnding); err != nil {
			return err
		}
		if err = t.waitPrompt(ctx, per); err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return wrapErr(contracts.ErrUnavailable, "no CLI prompt detected", err)
}

// command sends one line and waits for the prompt; it returns the output and
// a *contracts.Error when the output matches a vendor error pattern.
func (t *terminal) command(ctx context.Context, line string, timeout time.Duration) (string, error) {
	t.mark()
	if err := t.sendLine(ctx, line); err != nil {
		return "", err
	}
	if err := t.waitPrompt(ctx, timeout); err != nil {
		return t.output(), err
	}
	out := t.output()
	if el, bad := t.proc.errorLine(out); bad {
		return out, &contracts.Error{Code: contracts.ErrInvalid, Message: "device rejected command: " + el, Details: map[string]any{"error_line": el}}
	}
	return out, nil
}

// containsEcho reports whether text appears as typed input in out.
func containsEcho(out, text string) bool {
	text = strings.TrimSpace(text)
	if text == "" {
		return true
	}
	if len(text) > 32 {
		text = text[:32]
	}
	return strings.Contains(out, text)
}

// pasteLine sends one candidate line and waits for its echo (and, if
// wantPrompt, the prompt after it). Returns the device output.
func (t *terminal) pasteLine(ctx context.Context, line string, wantPrompt bool) (string, error) {
	t.mark()
	if err := t.sendLine(ctx, line); err != nil {
		return "", err
	}
	timeout := time.Duration(t.pace.LineTimeout)
	cond := func() bool { return containsEcho(t.output(), line) }
	what := "echo"
	if wantPrompt {
		cond = func() bool { return containsEcho(t.output(), line) && t.atPrompt() }
		what = "echo and prompt"
	}
	if err := t.wait(ctx, waitOpts{timeout: timeout, cond: cond, what: what}); err != nil {
		return t.output(), err
	}
	out := t.output()
	if el, bad := t.proc.errorLine(out); bad {
		return out, &contracts.Error{Code: contracts.ErrInvalid, Message: "device rejected line: " + el, Details: map[string]any{"error_line": el}}
	}
	return out, sleepCtx(ctx, time.Duration(t.pace.LineDelay))
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
