// Package serialport opens and controls tty devices for the host agent.
//
// Linux is the production target: arbitrary baud rates via termios2/BOTHER,
// 5-8 data bits, none/odd/even/mark/space parity (mark/space via CMSPAR),
// 1/2 stop bits (1.5 is mapped to CSTOPB, which the UART interprets as 1.5
// stop bits only with 5 data bits), RTS/CTS and XON/XOFF flow control,
// DTR/RTS control, CTS/DSR/DCD/RI status, and BREAK.
//
// DTR/DSR hardware flow control is NOT supported by the Linux tty layer;
// Apply returns ErrUnsupported for contracts.FlowDTRDSR.
//
// A darwin implementation exists for development and tests (pty pairs): it
// supports standard baud rates only and no mark/space parity. Other
// platforms return ErrUnsupported from Open.
package serialport

import (
	"errors"
	"fmt"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ErrUnsupported is returned for settings or operations the platform cannot do.
var ErrUnsupported = errors.New("serialport: unsupported")

// Port is an open tty. Read blocks until data is available (via the Go
// runtime poller); Close unblocks a pending Read.
type Port interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Close() error
	// Apply sets line settings (raw mode is always enforced).
	Apply(s contracts.SerialSettings) error
	// SetLines sets DTR and RTS.
	SetLines(dtr, rts bool) error
	// Lines returns the current modem line state.
	Lines() (contracts.ModemLines, error)
	// Break asserts BREAK for d.
	Break(d time.Duration) error
	// Name returns the device path.
	Name() string
}

// lineBits decodes a TIOCM bitmask into ModemLines.
func lineBits(v int, dtr, rts, cts, dsr, car, rng int) contracts.ModemLines {
	return contracts.ModemLines{
		DTR: v&dtr != 0, RTS: v&rts != 0, CTS: v&cts != 0,
		DSR: v&dsr != 0, DCD: v&car != 0, RI: v&rng != 0,
	}
}

// setLineBits returns v with DTR/RTS bits set or cleared.
func setLineBits(v int, dtrBit, rtsBit int, dtr, rts bool) int {
	v &^= dtrBit | rtsBit
	if dtr {
		v |= dtrBit
	}
	if rts {
		v |= rtsBit
	}
	return v
}

func validate(s contracts.SerialSettings) error {
	if s.Baud <= 0 {
		return fmt.Errorf("serialport: invalid baud %d", s.Baud)
	}
	if s.DataBits < 5 || s.DataBits > 8 {
		return fmt.Errorf("serialport: invalid data bits %d", s.DataBits)
	}
	switch s.StopBits {
	case 1, 1.5, 2:
	default:
		return fmt.Errorf("serialport: invalid stop bits %v", s.StopBits)
	}
	switch s.Parity {
	case contracts.ParityNone, contracts.ParityOdd, contracts.ParityEven, contracts.ParityMark, contracts.ParitySpace:
	default:
		return fmt.Errorf("serialport: invalid parity %q", s.Parity)
	}
	switch s.Flow {
	case contracts.FlowNone, contracts.FlowRTSCTS, contracts.FlowXONXOFF:
	case contracts.FlowDTRDSR:
		return fmt.Errorf("%w: dtrdsr flow control is not supported by the tty layer", ErrUnsupported)
	default:
		return fmt.Errorf("serialport: invalid flow %q", s.Flow)
	}
	return nil
}
