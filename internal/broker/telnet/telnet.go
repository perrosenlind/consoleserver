// Package telnet implements a small streaming Telnet codec (RFC 854/855):
// IAC escaping, a chunk-split-safe command/subnegotiation parser and a
// minimal option state table that only replies on state changes (avoiding
// negotiation loops, RFC 1143 spirit). It is shared by the RFC 2217 server
// (internal/broker/sol) and the Telnet client (internal/broker/netterm).
package telnet

// Telnet command bytes.
const (
	SE   byte = 240
	NOP  byte = 241
	DM   byte = 242
	BRK  byte = 243
	IP   byte = 244
	AO   byte = 245
	AYT  byte = 246
	EC   byte = 247
	EL   byte = 248
	GA   byte = 249
	SB   byte = 250
	WILL byte = 251
	WONT byte = 252
	DO   byte = 253
	DONT byte = 254
	IAC  byte = 255
)

// Telnet options.
const (
	OptBinary  byte = 0
	OptEcho    byte = 1
	OptSGA     byte = 3
	OptTTYPE   byte = 24
	OptNAWS    byte = 31
	OptComPort byte = 44
)

// MaxSubneg bounds a buffered subnegotiation payload; longer ones are discarded.
const MaxSubneg = 4096

// Escape appends p to dst with every 0xFF doubled.
func Escape(dst, p []byte) []byte {
	for _, b := range p {
		if b == IAC {
			dst = append(dst, IAC, IAC)
		} else {
			dst = append(dst, b)
		}
	}
	return dst
}

// Command is a parsed telnet command. For SB, Sub holds the unescaped payload
// (without the option byte). For bare commands (NOP, BRK, GA, ...) Option is 0.
type Command struct {
	Verb   byte
	Option byte
	Sub    []byte
}

// Negotiate returns IAC verb opt.
func Negotiate(verb, opt byte) []byte { return []byte{IAC, verb, opt} }

// Subneg returns IAC SB opt <escaped payload> IAC SE.
func Subneg(opt byte, payload []byte) []byte {
	out := make([]byte, 0, len(payload)+6)
	out = append(out, IAC, SB, opt)
	out = Escape(out, payload)
	return append(out, IAC, SE)
}

type pstate uint8

const (
	sData pstate = iota
	sIAC
	sVerb  // got IAC WILL/WONT/DO/DONT, waiting option
	sSBOpt // got IAC SB, waiting option
	sSB    // in subnegotiation payload
	sSBIAC // IAC inside subnegotiation
	sCR    // last data byte was CR (for CR NUL stripping)
)

// Parser is a streaming telnet parser. The zero value is ready to use.
// It is not safe for concurrent use.
type Parser struct {
	// StripCRNUL drops the NUL of a CR NUL pair (non-binary NVT mode).
	StripCRNUL bool

	st       pstate
	verb     byte
	sbOpt    byte
	sb       []byte
	overflow bool
}

// Feed parses in, appending application data to data and invoking onCmd for
// each complete command. It returns the extended data slice. Sub slices
// passed to onCmd are only valid during the callback.
func (p *Parser) Feed(in []byte, data []byte, onCmd func(Command)) []byte {
	for _, b := range in {
		switch p.st {
		case sData, sCR:
			wasCR := p.st == sCR
			p.st = sData
			if b == IAC {
				p.st = sIAC
				continue
			}
			if wasCR && b == 0 && p.StripCRNUL {
				continue
			}
			data = append(data, b)
			if b == '\r' {
				p.st = sCR
			}
		case sIAC:
			switch b {
			case IAC:
				data = append(data, IAC)
				p.st = sData
			case WILL, WONT, DO, DONT:
				p.verb = b
				p.st = sVerb
			case SB:
				p.st = sSBOpt
			default:
				p.st = sData
				if onCmd != nil {
					onCmd(Command{Verb: b})
				}
			}
		case sVerb:
			p.st = sData
			if onCmd != nil {
				onCmd(Command{Verb: p.verb, Option: b})
			}
		case sSBOpt:
			p.sbOpt = b
			p.sb = p.sb[:0]
			p.overflow = false
			p.st = sSB
		case sSB:
			if b == IAC {
				p.st = sSBIAC
				continue
			}
			p.sbAppend(b)
		case sSBIAC:
			switch b {
			case IAC:
				p.sbAppend(IAC)
				p.st = sSB
			case SE:
				p.st = sData
				if !p.overflow && onCmd != nil {
					onCmd(Command{Verb: SB, Option: p.sbOpt, Sub: p.sb})
				}
			default:
				// Malformed: treat as payload byte (lenient, like most stacks).
				p.sbAppend(b)
				p.st = sSB
			}
		}
	}
	return data
}

func (p *Parser) sbAppend(b byte) {
	if len(p.sb) >= MaxSubneg {
		p.overflow = true
		return
	}
	p.sb = append(p.sb, b)
}

// Options tracks the negotiated state of options on both sides and decides
// replies. Local = we perform the option (WILL/WONT side); Remote = the peer
// performs it (DO/DONT side). The zero value accepts nothing.
type Options struct {
	local, remote [256]bool
	// AcceptLocal / AcceptRemote decide whether to agree to a request.
	AcceptLocal  func(opt byte) bool
	AcceptRemote func(opt byte) bool
}

// Local reports whether we have the option enabled.
func (o *Options) Local(opt byte) bool { return o.local[opt] }

// Remote reports whether the peer has the option enabled.
func (o *Options) Remote(opt byte) bool { return o.remote[opt] }

// Request returns the bytes to ask for a state change (e.g. WILL opt), or nil
// if the state already matches. The state is set optimistically.
func (o *Options) Request(verb, opt byte) []byte {
	switch verb {
	case WILL:
		if o.local[opt] {
			return nil
		}
		o.local[opt] = true
	case WONT:
		if !o.local[opt] {
			return nil
		}
		o.local[opt] = false
	case DO:
		if o.remote[opt] {
			return nil
		}
		o.remote[opt] = true
	case DONT:
		if !o.remote[opt] {
			return nil
		}
		o.remote[opt] = false
	default:
		return nil
	}
	return Negotiate(verb, opt)
}

// Handle processes a received WILL/WONT/DO/DONT and returns the reply bytes
// (nil if no reply is due because the state did not change).
func (o *Options) Handle(c Command) []byte {
	opt := c.Option
	switch c.Verb {
	case WILL:
		if o.remote[opt] {
			return nil
		}
		if o.AcceptRemote != nil && o.AcceptRemote(opt) {
			o.remote[opt] = true
			return Negotiate(DO, opt)
		}
		return Negotiate(DONT, opt)
	case WONT:
		if !o.remote[opt] {
			return nil
		}
		o.remote[opt] = false
		return Negotiate(DONT, opt)
	case DO:
		if o.local[opt] {
			return nil
		}
		if o.AcceptLocal != nil && o.AcceptLocal(opt) {
			o.local[opt] = true
			return Negotiate(WILL, opt)
		}
		return Negotiate(WONT, opt)
	case DONT:
		if !o.local[opt] {
			return nil
		}
		o.local[opt] = false
		return Negotiate(WONT, opt)
	}
	return nil
}
