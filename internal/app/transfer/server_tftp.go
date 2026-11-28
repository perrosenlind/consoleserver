package transfer

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/pin/tftp/v3"
)

// tftpServer serves the chroot over TFTP. Single-port mode keeps every
// transfer on the bound socket, so no ephemeral socket is opened on other
// interfaces.
type tftpServer struct {
	b       *base
	mu      sync.Mutex
	servers []*tftp.Server
	conns   []net.PacketConn
	wg      sync.WaitGroup
}

func (t *tftpServer) read(filename string, rf io.ReaderFrom) error {
	rel, err := t.b.root.rel(filename)
	if err != nil {
		return err
	}
	f, err := t.b.root.r.Open(rel)
	if err != nil {
		return contracts.Errf(contracts.ErrNotFound, "file not found")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return contracts.Errf(contracts.ErrNotFound, "file not found")
	}
	if ot, ok := rf.(tftp.OutgoingTransfer); ok {
		ot.SetSize(fi.Size())
	}
	t.b.downloads.Add(1)
	_, err = rf.ReadFrom(f)
	return err
}

func (t *tftpServer) write(filename string, wt io.WriterTo) error {
	if !t.b.canWrite(nil) {
		return contracts.Errf(contracts.ErrForbidden, "uploads disabled")
	}
	rel, err := t.b.root.rel(filename)
	if err != nil {
		return err
	}
	if it, ok := wt.(tftp.IncomingTransfer); ok {
		if n, ok := it.Size(); ok && t.b.cfg.MaxFileSize > 0 && n > t.b.cfg.MaxFileSize {
			return errFileTooLarge
		}
	}
	up, err := t.b.root.create(rel, t.b.cfg.MaxFileSize, t.b.quota)
	if err != nil {
		return err
	}
	if _, err := wt.WriteTo(up); err != nil {
		up.Abort()
		return err
	}
	if err := up.Commit(); err != nil {
		return err
	}
	t.b.uploads.Add(1)
	return nil
}

func (t *tftpServer) listen(_ context.Context, addrs []string) ([]string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var got []string
	for _, a := range addrs {
		ua, err := net.ResolveUDPAddr("udp", a)
		if err != nil {
			return nil, contracts.Errf(contracts.ErrInvalid, "bad bind "+a)
		}
		conn, err := net.ListenUDP("udp", ua)
		if err != nil {
			return nil, bindHint(a, err)
		}
		s := tftp.NewServer(t.read, t.write)
		s.EnableSinglePort()
		idle := time.Duration(t.b.cfg.IdleTimeout)
		if idle > 10*time.Second {
			idle = 5 * time.Second
		}
		s.SetTimeout(idle)
		s.SetRetries(5)
		t.servers = append(t.servers, s)
		t.conns = append(t.conns, conn)
		got = append(got, conn.LocalAddr().String())
		t.wg.Add(1)
		go func() {
			defer t.wg.Done()
			_ = s.Serve(conn)
		}()
	}
	return got, nil
}

func (t *tftpServer) shutdown(_ context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, s := range t.servers {
		s.Shutdown()
	}
	for _, c := range t.conns {
		c.Close()
	}
	t.wg.Wait()
	t.servers, t.conns = nil, nil
	return nil
}
