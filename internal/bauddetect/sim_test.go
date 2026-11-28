package bauddetect

import (
	"context"
	"math/rand"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// UART simulation used to validate scoring: text is framed 8N1 at a "true"
// baud rate into a line-level bit stream (with idle gaps), and a receiver
// at another rate resynchronises on every falling start edge and samples
// mid-bit at its own (wrong) bit period, exactly like a real UART. A stop
// bit sampled low is a framing error. What the application then reads
// depends on termios: with INPCK set (and neither IGNPAR nor PARMRK) the
// byte is read as \0 (feNUL); in raw mode (INPCK clear, cfmakeraw) n_tty
// delivers the misframed byte as decoded (feRaw). A break (all-zero data
// and stop bit) is NUL in both.

// line is a bit stream at the sender's rate: 1 = idle/mark, 0 = space.
type line struct {
	bits []byte
	baud float64
}

// encode8N1 frames text at baud with random idle gaps of 0..maxGap bit
// times between characters (seeded, deterministic).
func encode8N1(text []byte, baud int, maxGap int, seed int64) line {
	r := rand.New(rand.NewSource(seed))
	bits := make([]byte, 0, len(text)*12+20)
	for i := 0; i < 10; i++ {
		bits = append(bits, 1) // idle lead-in
	}
	for _, c := range text {
		bits = append(bits, 0) // start
		for k := 0; k < 8; k++ {
			bits = append(bits, (c>>k)&1) // LSB first
		}
		bits = append(bits, 1) // stop
		for g := r.Intn(maxGap + 1); g > 0; g-- {
			bits = append(bits, 1)
		}
	}
	for i := 0; i < 20; i++ {
		bits = append(bits, 1)
	}
	return line{bits: bits, baud: float64(baud)}
}

func (l line) level(t float64) byte {
	i := int(t * l.baud)
	if i < 0 || i >= len(l.bits) {
		return 1
	}
	return l.bits[i]
}

// Framing-error delivery modes.
type feMode int

const (
	feNUL feMode = iota // INPCK set: misframed bytes read as NUL
	feRaw               // raw mode: misframed bytes delivered as decoded
)

var feModes = []feMode{feNUL, feRaw}

func (m feMode) String() string {
	if m == feRaw {
		return "raw"
	}
	return "nul"
}

// receive decodes l with a UART at rxBaud.
func receive(l line, rxBaud int, mode feMode) []byte {
	R := float64(rxBaud)
	var out []byte
	i := 1
	for {
		// Next falling edge at or after index i.
		for i < len(l.bits) && !(l.bits[i] == 0 && l.bits[i-1] == 1) {
			i++
		}
		if i >= len(l.bits) {
			return out
		}
		te := float64(i) / l.baud
		if l.level(te+0.5/R) != 0 { // glitch: false start bit
			i++
			continue
		}
		var c byte
		for k := 0; k < 8; k++ {
			c |= l.level(te+(1.5+float64(k))/R) << k
		}
		if l.level(te+9.5/R) == 0 && mode == feNUL {
			c = 0 // framing error -> NUL
		}
		out = append(out, c)
		// Resume edge search after the stop-bit sample point.
		next := int((te + 9.5/R) * l.baud)
		if next <= i {
			next = i + 1
		}
		i = next
	}
}

// garble returns text sent at trueBaud as seen by a receiver at rxBaud.
func garble(text []byte, trueBaud, rxBaud int, seed int64, mode feMode) []byte {
	return receive(encode8N1(text, trueBaud, 2, seed), rxBaud, mode)
}

const bootText = "\r\nU-Boot 2026.01 (Nov 28 2026 - 10:00:00 +0000)\r\n\r\n" +
	"CPU:   ARMv8 Processor rev 4\r\nDRAM:  1 GiB\r\nLoading kernel from flash...\r\n" +
	"Starting kernel ...\r\n[    0.000000] Booting Linux on physical CPU 0x0\r\n" +
	"[    0.000000] Linux version 6.12.0 (build@example) #1 SMP\r\n" +
	"[    1.234567] eth0: link up, 1000 Mbps, full duplex\r\n" +
	"[    2.345678] Serial: 8250/16550 driver, 4 ports\r\n\r\n" +
	"System is starting...\r\nFGT-LAB-A login: "

const promptText = "\r\nFGT-LAB-A # "

// simPort is a Port backed by the UART simulation. The device talks at
// trueBaud: on each listen window it emits text (if chatty), and after a CR
// probe it answers with a prompt.
type simPort struct {
	mu        sync.Mutex
	trueBaud  int
	mode      feMode
	text      string // emitted once per listen window; "" = silent device
	cur       contracts.SerialSettings
	applied   []contracts.SerialSettings
	reads     int // reads since the last ApplySettings
	probed    bool
	probes    int
	failRates map[int]bool
	failAll   bool
	probeErr  error
	onRead    func()
}

func (p *simPort) ApplySettings(s contracts.SerialSettings) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.applied = append(p.applied, s)
	if p.failAll || p.failRates[s.Baud] {
		return errSim
	}
	p.cur = s
	p.reads = 0
	return nil
}

func (p *simPort) Read(ctx context.Context, d time.Duration) []byte {
	if p.onRead != nil {
		p.onRead()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reads++
	if ctx.Err() != nil {
		return nil
	}
	switch {
	case p.probed:
		p.probed = false
		return garble([]byte(promptText), p.trueBaud, p.cur.Baud, int64(p.cur.Baud), p.mode)
	case p.reads == 2 && p.text != "": // reads == 1 is the settle window
		return garble([]byte(p.text), p.trueBaud, p.cur.Baud, int64(p.cur.Baud), p.mode)
	}
	return nil
}

func (p *simPort) SendCR() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.probes++
	if p.probeErr != nil {
		return p.probeErr
	}
	p.probed = true
	return nil
}

type simErr string

func (e simErr) Error() string { return string(e) }

const errSim = simErr("sim: unsupported")

// passivePort hides SendCR (a Port that cannot probe).
type passivePort struct{ sp *simPort }

func (p passivePort) ApplySettings(s contracts.SerialSettings) error {
	return p.sp.ApplySettings(s)
}
func (p passivePort) Read(ctx context.Context, d time.Duration) []byte {
	return p.sp.Read(ctx, d)
}
