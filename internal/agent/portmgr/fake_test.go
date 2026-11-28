package portmgr

import (
	"io"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// fakeConn is an in-memory Conn: tests feed RX via rxw and observe TX on txc.
type fakeConn struct {
	rxr *io.PipeReader
	rxw *io.PipeWriter

	mu       sync.Mutex
	tx       []byte
	txc      chan []byte
	settings contracts.SerialSettings
	dtr, rts bool
	breaks   []time.Duration
	closed   bool
	writeDly time.Duration
}

func newFakeConn() *fakeConn {
	r, w := io.Pipe()
	return &fakeConn{rxr: r, rxw: w, txc: make(chan []byte, 1024)}
}

func (f *fakeConn) Read(b []byte) (int, error) { return f.rxr.Read(b) }

func (f *fakeConn) Write(b []byte) (int, error) {
	if f.writeDly > 0 {
		time.Sleep(f.writeDly)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, io.ErrClosedPipe
	}
	f.tx = append(f.tx, b...)
	c := append([]byte(nil), b...)
	select {
	case f.txc <- c:
	default:
	}
	return len(b), nil
}

func (f *fakeConn) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	_ = f.rxr.Close()
	return nil
}

func (f *fakeConn) Apply(s contracts.SerialSettings) error {
	f.mu.Lock()
	f.settings = s
	f.mu.Unlock()
	return nil
}

func (f *fakeConn) SetLines(dtr, rts bool) error {
	f.mu.Lock()
	f.dtr, f.rts = dtr, rts
	f.mu.Unlock()
	return nil
}

func (f *fakeConn) Lines() (contracts.ModemLines, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return contracts.ModemLines{DTR: f.dtr, RTS: f.rts, CTS: true}, nil
}

func (f *fakeConn) Break(d time.Duration) error {
	f.mu.Lock()
	f.breaks = append(f.breaks, d)
	f.mu.Unlock()
	return nil
}

func (f *fakeConn) txBytes() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.tx...)
}
