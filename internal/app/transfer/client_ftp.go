package transfer

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"time"

	"github.com/jlaffaye/ftp"
)

type ftpClient struct{ d *net.Dialer }

func (f *ftpClient) connect(ctx context.Context, req *Request, cred Credential) (*ftp.ServerConn, func(), error) {
	idle := time.Duration(req.IdleTimeout)
	opts := []ftp.DialOption{
		ftp.DialWithContext(ctx),
		ftp.DialWithDialer(*f.d),
		ftp.DialWithTimeout(time.Duration(req.ConnectTimeout)),
		ftp.DialWithShutTimeout(idle),
	}
	if req.Protocol != ProtoFTP {
		sn := req.TLSServerName
		if sn == "" {
			sn = req.Host
		}
		tc := &tls.Config{ServerName: sn, InsecureSkipVerify: req.TLSInsecureSkipVerify, MinVersion: tls.VersionTLS12} //nolint:gosec // operator opt-in
		// Session reuse between control and data connections is required by
		// many FTPS servers.
		tc.ClientSessionCache = tls.NewLRUClientSessionCache(4)
		if req.Protocol == ProtoFTPS {
			opts = append(opts, ftp.DialWithExplicitTLS(tc))
		} else {
			opts = append(opts, ftp.DialWithTLS(tc))
		}
	}
	c, err := ftp.Dial(req.addr(), opts...)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Quit() })
	user, pass := cred.Username, cred.Password
	if user == "" {
		user, pass = "anonymous", "anonymous@"
	}
	if err := c.Login(user, pass); err != nil {
		stop()
		_ = c.Quit()
		return nil, nil, err
	}
	return c, func() { stop(); _ = c.Quit() }, nil
}

func (f *ftpClient) open(ctx context.Context, req *Request, cred Credential) (io.ReadCloser, int64, error) {
	c, closeConn, err := f.connect(ctx, req, cred)
	if err != nil {
		return nil, 0, err
	}
	size, err := c.FileSize(req.RemotePath)
	if err != nil {
		size = -1
	}
	resp, err := c.Retr(req.RemotePath)
	if err != nil {
		closeConn()
		return nil, 0, err
	}
	if idle := time.Duration(req.IdleTimeout); idle > 0 {
		_ = resp.SetDeadline(time.Now().Add(time.Duration(req.Timeout)))
	}
	return &onceCloser{Reader: resp, close: func() error {
		err := resp.Close()
		closeConn()
		return err
	}}, size, nil
}

func (f *ftpClient) store(ctx context.Context, req *Request, cred Credential, r io.Reader, size int64) error {
	c, closeConn, err := f.connect(ctx, req, cred)
	if err != nil {
		return err
	}
	defer closeConn()
	return c.Stor(req.RemotePath, r)
}
