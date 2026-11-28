package netterm

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/backend"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Telnet protocol bytes (RFC 854/855) used by the client.
const (
	tSE   byte = 240
	tBRK  byte = 243
	tSB   byte = 250
	tWILL byte = 251
	tWONT byte = 252
	tDO   byte = 253
	tDONT byte = 254
	tIAC  byte = 255

	optBinary byte = 0
	optEcho   byte = 1
	optSGA    byte = 3
	optTTYPE  byte = 24
	optNAWS   byte = 31

	ttypeIS   byte = 0
	ttypeSEND byte = 1

	maxSub = 1024 // bound on a subnegotiation payload
)

// tcmd is a decoded telnet command.
type tcmd struct {
	verb, opt byte
	sub       []byte
}

// tparser is a small incremental telnet decoder (private copy; see
// internal/broker/telnet for the shared codec).
type tparser struct {
	state   int
	verb    byte
	sbOpt   byte
	sub     []byte
	lastCR  bool
	stripCR bool // strip NUL after CR (non-binary NVT)
}

const (
	psData = iota
	psIAC
	psVerb
	psSBOpt
	psSB
	psSBIAC
)

// feed decodes in, appending data bytes to dst and calling on for commands.
func (p *tparser) feed(in, dst []byte, on func(tcmd)) []byte {
	for _, b := range in {
		switch p.state {
		case psData:
			if b == tIAC {
				p.state = psIAC
				continue
			}
			if p.stripCR && p.lastCR && b == 0 {
				p.lastCR = false
				continue
			}
			p.lastCR = b == '\r'
			dst = append(dst, b)
		case psIAC:
			switch b {
			case tIAC:
				dst = append(dst, tIAC)
				p.lastCR = false
				p.state = psData
			case tWILL, tWONT, tDO, tDONT:
				p.verb = b
				p.state = psVerb
			case tSB:
				p.state = psSBOpt
			default:
				on(tcmd{verb: b})
				p.state = psData
			}
		case psVerb:
			on(tcmd{verb: p.verb, opt: b})
			p.state = psData
		case psSBOpt:
			p.sbOpt = b
			p.sub = p.sub[:0]
			p.state = psSB
		case psSB:
			if b == tIAC {
				p.state = psSBIAC
				continue
			}
			if len(p.sub) < maxSub {
				p.sub = append(p.sub, b)
			}
		case psSBIAC:
			switch b {
			case tIAC:
				if len(p.sub) < maxSub {
					p.sub = append(p.sub, tIAC)
				}
				p.state = psSB
			case tSE:
				on(tcmd{verb: tSB, opt: p.sbOpt, sub: append([]byte(nil), p.sub...)})
				p.state = psData
			default: // protocol error: abandon the subnegotiation
				p.state = psData
			}
		}
	}
	return dst
}

// escapeIAC appends p to dst doubling IAC bytes.
func escapeIAC(dst, p []byte) []byte {
	for _, b := range p {
		if b == tIAC {
			dst = append(dst, tIAC)
		}
		dst = append(dst, b)
	}
	return dst
}

func subneg(opt byte, payload []byte) []byte {
	b := []byte{tIAC, tSB, opt}
	b = escapeIAC(b, payload)
	return append(b, tIAC, tSE)
}

// TelnetOptions configures DialTelnet.
type TelnetOptions struct {
	Profile Profile
	Cols    int // default 80
	Rows    int // default 24
	Logger  *slog.Logger
	Dial    DialFunc // optional
	// Login, when it carries a username or password, runs a scripted
	// login on the first prompts (see TelnetLogin).
	Login *TelnetLogin
}

// Telnet is a Telnet client session endpoint.
type Telnet struct {
	conn net.Conn
	log  *slog.Logger
	term string

	wmu sync.Mutex // serializes writes on conn

	mu         sync.Mutex
	us, them   map[byte]bool // option enabled on our / their side
	pendUs     map[byte]bool // we sent WILL, awaiting DO/DONT
	pendThem   map[byte]bool // we sent DO, awaiting WILL/WONT
	cols, rows int
	closed     bool
	parser     tparser
	login      *loginState // nil: no scripted login; only touched by Run (and Close)
}

var (
	_ backend.Endpoint = (*Telnet)(nil)
	_ backend.Breaker  = (*Telnet)(nil)
)

// DialTelnet connects and starts option negotiation.
func DialTelnet(ctx context.Context, o TelnetOptions) (*Telnet, error) {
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
	addr, err := o.Profile.address(contracts.KindTelnet)
	if err != nil {
		return nil, err
	}
	conn, err := dialTCP(ctx, o.Profile, addr, o.Dial)
	if err != nil {
		return nil, err
	}
	t := &Telnet{
		conn: conn, log: log.With("telnet", addr), term: strings.ToUpper(o.Profile.term()),
		us: map[byte]bool{}, them: map[byte]bool{}, pendUs: map[byte]bool{}, pendThem: map[byte]bool{},
		cols: o.Cols, rows: o.Rows,
	}
	t.parser.stripCR = true
	t.login = newLoginState(o.Login, time.Now())
	t.mu.Lock()
	var out []byte
	for _, opt := range []byte{optNAWS, optTTYPE} {
		t.pendUs[opt] = true
		out = append(out, tIAC, tWILL, opt)
	}
	for _, opt := range []byte{optSGA, optEcho} {
		t.pendThem[opt] = true
		out = append(out, tIAC, tDO, opt)
	}
	t.mu.Unlock()
	if err := t.write(out); err != nil {
		conn.Close()
		return nil, backend.Unavailable("netterm: telnet negotiation: " + err.Error())
	}
	t.log.Info("telnet session established")
	return t, nil
}

func (t *Telnet) write(b []byte) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	t.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := t.conn.Write(b)
	return err
}

func localOK(opt byte) bool  { return opt == optNAWS || opt == optTTYPE || opt == optBinary }
func remoteOK(opt byte) bool { return opt == optEcho || opt == optSGA || opt == optBinary }

func (t *Telnet) nawsLocked() []byte {
	var p [4]byte
	binary.BigEndian.PutUint16(p[0:], uint16(t.cols))
	binary.BigEndian.PutUint16(p[2:], uint16(t.rows))
	return subneg(optNAWS, p[:])
}

// handle reacts to one command; it returns bytes to send. Replies are only
// sent on state changes, so negotiation cannot loop.
func (t *Telnet) handle(c tcmd) []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []byte
	switch c.verb {
	case tDO:
		if !localOK(c.opt) {
			return []byte{tIAC, tWONT, c.opt}
		}
		if !t.us[c.opt] {
			t.us[c.opt] = true
			if !t.pendUs[c.opt] {
				out = append(out, tIAC, tWILL, c.opt)
			}
			if c.opt == optNAWS {
				out = append(out, t.nawsLocked()...)
			}
		}
		delete(t.pendUs, c.opt)
	case tDONT:
		if t.us[c.opt] {
			t.us[c.opt] = false
			out = append(out, tIAC, tWONT, c.opt)
		}
		delete(t.pendUs, c.opt)
	case tWILL:
		if !remoteOK(c.opt) {
			return []byte{tIAC, tDONT, c.opt}
		}
		if !t.them[c.opt] {
			t.them[c.opt] = true
			if !t.pendThem[c.opt] {
				out = append(out, tIAC, tDO, c.opt)
			}
		}
		delete(t.pendThem, c.opt)
		if c.opt == optBinary {
			t.parser.stripCR = false
		}
	case tWONT:
		if t.them[c.opt] {
			t.them[c.opt] = false
			out = append(out, tIAC, tDONT, c.opt)
		}
		delete(t.pendThem, c.opt)
		if c.opt == optBinary {
			t.parser.stripCR = true
		}
	case tSB:
		if c.opt == optTTYPE && len(c.sub) > 0 && c.sub[0] == ttypeSEND && t.us[optTTYPE] {
			out = append(out, subneg(optTTYPE, append([]byte{ttypeIS}, t.term...))...)
		}
	}
	return out
}

// Run implements backend.Endpoint.
func (t *Telnet) Run(ctx context.Context, sink backend.Sink) error {
	sink.State(contracts.SessionActive)
	stop := context.AfterFunc(ctx, func() { t.Close(context.Background()) })
	defer stop()
	buf := make([]byte, 16<<10)
	var data []byte
	for {
		n, err := t.conn.Read(buf)
		if n > 0 {
			var replies []byte
			// The parser is only used on this goroutine (handle runs inline).
			data = t.parser.feed(buf[:n], data[:0], func(c tcmd) { replies = append(replies, t.handle(c)...) })
			if len(data) > 0 {
				sink.RX(time.Now().UnixNano(), append([]byte(nil), data...))
				if err := t.runLogin(data, sink); err != nil {
					return err
				}
			}
			if len(replies) > 0 {
				if werr := t.write(replies); werr != nil && !t.isClosed() {
					return backend.Unavailable("netterm: telnet write: " + werr.Error())
				}
			}
		}
		if err != nil {
			if ctx.Err() != nil || t.isClosed() || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return backend.Unavailable("netterm: telnet connection lost: " + err.Error())
		}
	}
}

// runLogin advances the scripted login with RX data. Credentials are
// written straight to the connection (never through the session TX path).
func (t *Telnet) runLogin(data []byte, sink backend.Sink) error {
	t.mu.Lock()
	st := t.login
	t.mu.Unlock()
	if st == nil {
		return nil
	}
	t.mu.Lock()
	send, stage := st.feed(data, time.Now())
	if st.done {
		t.login = nil
	}
	t.mu.Unlock()
	if len(send) > 0 {
		err := t.writeData(send)
		for i := range send {
			send[i] = 0
		}
		if err != nil && !t.isClosed() {
			return err
		}
	}
	if stage != "" {
		t.log.Info("telnet scripted login", "stage", stage)
		sink.Event(loginEvent(stage))
	}
	return nil
}

func (t *Telnet) isClosed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

// Write sends TX bytes, IAC-escaped; a CR not followed by LF becomes CR NUL
// unless BINARY was negotiated for our side.
//
// Session TX disarms a pending scripted login once the user drives the
// session (any TX after the password was sent, or TX other than bare
// CR/LF before it), so credentials are never typed into a prompt of a
// system the user reached from this one (e.g. a nested telnet).
func (t *Telnet) Write(_ context.Context, p []byte) error {
	t.mu.Lock()
	if st := t.login; st != nil && st.userDriving(p) {
		st.finish()
		t.login = nil
	}
	t.mu.Unlock()
	return t.writeData(p)
}

// writeData IAC-escapes and writes p (also used for login credentials).
func (t *Telnet) writeData(p []byte) error {
	t.mu.Lock()
	binaryOut := t.us[optBinary]
	t.mu.Unlock()
	out := make([]byte, 0, len(p)+8)
	for i, b := range p {
		if b == tIAC {
			out = append(out, tIAC, tIAC)
			continue
		}
		out = append(out, b)
		if b == '\r' && !binaryOut && (i+1 == len(p) || p[i+1] != '\n') {
			out = append(out, 0)
		}
	}
	if err := t.write(out); err != nil {
		return backend.Unavailable("netterm: telnet write: " + err.Error())
	}
	return nil
}

// Resize records the size and sends NAWS if negotiated.
func (t *Telnet) Resize(_ context.Context, cols, rows int) error {
	if cols <= 0 || rows <= 0 || cols > 0xFFFF || rows > 0xFFFF {
		return contracts.Errf(contracts.ErrInvalid, "netterm: invalid size")
	}
	t.mu.Lock()
	t.cols, t.rows = cols, rows
	var out []byte
	if t.us[optNAWS] {
		out = t.nawsLocked()
	}
	t.mu.Unlock()
	if out == nil {
		return nil
	}
	return t.write(out)
}

// SendBreak sends IAC BRK (the duration is not expressible in Telnet).
func (t *Telnet) SendBreak(context.Context, time.Duration) error {
	if err := t.write([]byte{tIAC, tBRK}); err != nil {
		return backend.Unavailable("netterm: telnet break: " + err.Error())
	}
	return nil
}

// Close implements backend.Endpoint. It is idempotent.
func (t *Telnet) Close(context.Context) error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	if t.login != nil {
		t.login.finish()
		t.login = nil
	}
	t.mu.Unlock()
	t.conn.Close()
	return nil
}
