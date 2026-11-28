package transfer

import (
	"context"
	"io"
	"net"
	"time"

	"github.com/pin/tftp/v3"
)

type tftpClient struct{ src net.IP }

func (t *tftpClient) client(req *Request) (*tftp.Client, error) {
	c, err := tftp.NewClient(req.addr())
	if err != nil {
		return nil, err
	}
	if t.src != nil {
		if err := c.SetLocalAddr(t.src.String()); err != nil {
			return nil, err
		}
	}
	idle := time.Duration(req.IdleTimeout)
	retries := 5
	per := idle / time.Duration(retries)
	if per < 500*time.Millisecond {
		per = 500 * time.Millisecond
	}
	c.SetTimeout(per)
	c.SetRetries(retries)
	if req.BlockSize > 0 {
		c.SetBlockSize(req.BlockSize)
	}
	c.RequestTSize(true)
	return c, nil
}

// open streams the remote file through a pipe; the TFTP receive loop runs
// in a goroutine and aborts when the pipe reader is closed (cancellation).
func (t *tftpClient) open(ctx context.Context, req *Request, _ Credential) (io.ReadCloser, int64, error) {
	c, err := t.client(req)
	if err != nil {
		return nil, 0, err
	}
	wt, err := c.Receive(req.RemotePath, "octet")
	if err != nil {
		return nil, 0, err
	}
	size := int64(-1)
	if it, ok := wt.(tftp.IncomingTransfer); ok {
		if n, ok := it.Size(); ok {
			size = n
		}
	}
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		_, err := wt.WriteTo(pw)
		pw.CloseWithError(err)
		done <- err
	}()
	stop := context.AfterFunc(ctx, func() { pr.CloseWithError(ctx.Err()) })
	return &onceCloser{Reader: pr, close: func() error {
		stop()
		pr.Close()
		err := <-done
		if err == io.ErrClosedPipe {
			err = nil
		}
		return err
	}}, size, nil
}

func (t *tftpClient) store(ctx context.Context, req *Request, _ Credential, r io.Reader, size int64) error {
	c, err := t.client(req)
	if err != nil {
		return err
	}
	rf, err := c.Send(req.RemotePath, "octet")
	if err != nil {
		return err
	}
	if ot, ok := rf.(tftp.OutgoingTransfer); ok && size >= 0 {
		ot.SetSize(size)
	}
	_, err = rf.ReadFrom(r)
	return err
}
