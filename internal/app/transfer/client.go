package transfer

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/files"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Protocol is a client transfer protocol.
type Protocol string

const (
	ProtoTFTP         Protocol = "tftp"
	ProtoFTP          Protocol = "ftp"
	ProtoFTPS         Protocol = "ftps"          // explicit (AUTH TLS)
	ProtoFTPSImplicit Protocol = "ftps-implicit" // TLS from the first byte
	ProtoSFTP         Protocol = "sftp"
	ProtoSCP          Protocol = "scp"
)

// Direction of a client transfer.
type Direction string

const (
	Get Direction = "get" // remote -> local
	Put Direction = "put" // local -> remote
)

// Request describes one client transfer. It contains no secrets: the
// credential is referenced by CredentialRef and resolved at run time.
type Request struct {
	Protocol      Protocol  `json:"protocol"`
	Direction     Direction `json:"direction"`
	Host          string    `json:"host"`
	Port          int       `json:"port,omitempty"` // default per protocol
	RemotePath    string    `json:"remote_path"`
	LocalPath     string    `json:"local_path"` // relative to the files root
	Overwrite     bool      `json:"overwrite,omitempty"`
	CredentialRef string    `json:"credential_ref,omitempty"`
	Username      string    `json:"username,omitempty"` // overrides Credential.Username

	SourceAddress string `json:"source_address,omitempty"` // local IP to bind
	Interface     string `json:"interface,omitempty"`      // local interface name to bind

	Timeout        contracts.Duration `json:"timeout,omitempty"`         // overall; default 30m
	ConnectTimeout contracts.Duration `json:"connect_timeout,omitempty"` // default 15s
	IdleTimeout    contracts.Duration `json:"idle_timeout,omitempty"`    // default 60s
	RateLimit      int64              `json:"rate_limit,omitempty"`      // bytes/s; 0 = unlimited

	// SSH (sftp/scp): expected host key "SHA256:<base64>" fingerprint.
	// Required unless InsecureIgnoreHostKey.
	HostKeyFingerprint    string `json:"host_key_fingerprint,omitempty"`
	InsecureIgnoreHostKey bool   `json:"insecure_ignore_host_key,omitempty"`
	// FTPS: skip server certificate verification (lab equipment with
	// self-signed certs).
	TLSInsecureSkipVerify bool   `json:"tls_insecure_skip_verify,omitempty"`
	TLSServerName         string `json:"tls_server_name,omitempty"`
	// TFTP block size (RFC 2348); 0 = 512.
	BlockSize int `json:"block_size,omitempty"`
}

// DefaultPort returns the well-known port for p.
func DefaultPort(p Protocol) int {
	switch p {
	case ProtoTFTP:
		return 69
	case ProtoFTP, ProtoFTPS:
		return 21
	case ProtoFTPSImplicit:
		return 990
	case ProtoSFTP, ProtoSCP:
		return 22
	}
	return 0
}

// Validate checks the request and fills defaults.
func (r *Request) Validate() error {
	inv := func(m string) error { return contracts.Errf(contracts.ErrInvalid, m) }
	switch r.Protocol {
	case ProtoTFTP, ProtoFTP, ProtoFTPS, ProtoFTPSImplicit, ProtoSFTP, ProtoSCP:
	default:
		return inv("unsupported protocol")
	}
	if r.Direction != Get && r.Direction != Put {
		return inv("direction must be get or put")
	}
	if r.Host == "" || strings.ContainsAny(r.Host, " /\t\n") {
		return inv("invalid host")
	}
	if r.Port == 0 {
		r.Port = DefaultPort(r.Protocol)
	}
	if r.Port < 1 || r.Port > 65535 {
		return inv("invalid port")
	}
	if r.RemotePath == "" || strings.ContainsAny(r.RemotePath, "\x00\n\r") {
		return inv("invalid remote_path")
	}
	lp, err := files.CleanPath(r.LocalPath)
	if err != nil {
		return err
	}
	if lp == "." {
		return inv("local_path required")
	}
	r.LocalPath = lp
	if r.SourceAddress != "" && net.ParseIP(r.SourceAddress) == nil {
		return inv("source_address must be an IP address")
	}
	if r.SourceAddress != "" && r.Interface != "" {
		return inv("set source_address or interface, not both")
	}
	if r.RateLimit < 0 {
		return inv("rate_limit must be >= 0")
	}
	if r.BlockSize != 0 && (r.BlockSize < 8 || r.BlockSize > 65464) {
		return inv("block_size out of range")
	}
	if (r.Protocol == ProtoSFTP || r.Protocol == ProtoSCP) && r.HostKeyFingerprint == "" && !r.InsecureIgnoreHostKey {
		return inv("host_key_fingerprint required (or insecure_ignore_host_key)")
	}
	if r.Timeout == 0 {
		r.Timeout = contracts.Duration(30 * time.Minute)
	}
	if r.ConnectTimeout == 0 {
		r.ConnectTimeout = contracts.Duration(15 * time.Second)
	}
	if r.IdleTimeout == 0 {
		r.IdleTimeout = contracts.Duration(60 * time.Second)
	}
	return nil
}

func (r *Request) addr() string { return net.JoinHostPort(r.Host, strconv.Itoa(r.Port)) }

// LocalStore is the local side of client transfers (the files root).
type LocalStore interface {
	Open(ctx context.Context, path string) (io.ReadCloser, int64, error)
	Save(ctx context.Context, path string, r io.Reader, overwrite bool) (int64, error)
}

// FilesStore adapts *files.Manager to LocalStore (atomic uploads, sandboxed).
type FilesStore struct{ M *files.Manager }

func (s FilesStore) Open(ctx context.Context, p string) (io.ReadCloser, int64, error) {
	f, e, err := s.M.Open(ctx, p)
	if err != nil {
		return nil, 0, err
	}
	return f, e.Size, nil
}

func (s FilesStore) Save(ctx context.Context, p string, r io.Reader, overwrite bool) (int64, error) {
	res, err := s.M.Upload(ctx, p, r, files.UploadOptions{Overwrite: overwrite})
	return res.Size, err
}

// Interfaces resolves a local interface name to its addresses. Replaceable
// for tests.
type Interfaces func(name string) ([]net.IP, error)

// SystemInterfaces looks up addresses via the net package.
func SystemInterfaces(name string) ([]net.IP, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil, contracts.Errf(contracts.ErrNotFound, "interface "+name+" not found")
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			out = append(out, ipn.IP)
		}
	}
	return out, nil
}

// Client runs client transfers.
type Client struct {
	Creds      CredentialProvider
	Store      LocalStore
	Interfaces Interfaces // default SystemInterfaces
	Log        *slog.Logger
}

// Result summarizes a finished transfer.
type Result struct {
	Bytes    int64         `json:"bytes"`
	Duration time.Duration `json:"duration_ns"`
}

// sourceIP picks the local bind address for a request. For an interface,
// the first address of the same family as the target is used.
func (c *Client) sourceIP(ctx context.Context, req *Request) (net.IP, error) {
	if req.SourceAddress != "" {
		return net.ParseIP(req.SourceAddress), nil
	}
	if req.Interface == "" {
		return nil, nil
	}
	lookup := c.Interfaces
	if lookup == nil {
		lookup = SystemInterfaces
	}
	ips, err := lookup(req.Interface)
	if err != nil {
		return nil, err
	}
	want4 := true
	if ip := net.ParseIP(req.Host); ip != nil {
		want4 = ip.To4() != nil
	} else if addrs, err := net.DefaultResolver.LookupIPAddr(ctx, req.Host); err == nil && len(addrs) > 0 {
		want4 = addrs[0].IP.To4() != nil
	}
	for _, ip := range ips {
		if (ip.To4() != nil) == want4 && !ip.IsLinkLocalUnicast() {
			return ip, nil
		}
	}
	return nil, contracts.Errf(contracts.ErrInvalid, "interface "+req.Interface+" has no usable address")
}

func (c *Client) dialer(src net.IP, req *Request) *net.Dialer {
	d := &net.Dialer{Timeout: time.Duration(req.ConnectTimeout)}
	if src != nil {
		d.LocalAddr = &net.TCPAddr{IP: src}
	}
	return d
}

func (c *Client) credential(ctx context.Context, req *Request) (Credential, error) {
	var cred Credential
	if req.CredentialRef != "" {
		if c.Creds == nil {
			return cred, contracts.Errf(contracts.ErrUnavailable, "no credential provider")
		}
		var err error
		cred, err = c.Creds.Credential(ctx, req.CredentialRef)
		if err != nil {
			// Never echo provider errors verbatim: they might contain secret material.
			return Credential{}, contracts.Errf(contracts.ErrNotFound, "credential "+req.CredentialRef+" unavailable")
		}
	}
	if req.Username != "" {
		cred.Username = req.Username
	}
	return cred, nil
}

// Run performs a transfer synchronously. prog may be nil.
func (c *Client) Run(ctx context.Context, req Request, prog *Progress) (Result, error) {
	if err := req.Validate(); err != nil {
		return Result{}, err
	}
	if c.Store == nil {
		return Result{}, contracts.Errf(contracts.ErrUnavailable, "no local store")
	}
	if prog == nil {
		prog = NewProgress()
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(req.Timeout))
	defer cancel()
	start := time.Now()
	cred, err := c.credential(ctx, &req)
	if err != nil {
		return Result{}, err
	}
	src, err := c.sourceIP(ctx, &req)
	if err != nil {
		return Result{}, err
	}
	lim := NewLimiter(req.RateLimit)
	var pc protoClient
	switch req.Protocol {
	case ProtoTFTP:
		pc = &tftpClient{src: src}
	case ProtoFTP, ProtoFTPS, ProtoFTPSImplicit:
		pc = &ftpClient{d: c.dialer(src, &req)}
	case ProtoSFTP:
		pc = &sshClient{d: c.dialer(src, &req), scp: false}
	case ProtoSCP:
		pc = &sshClient{d: c.dialer(src, &req), scp: true}
	}
	var n int64
	if req.Direction == Get {
		n, err = c.get(ctx, pc, &req, cred, lim, prog)
	} else {
		n, err = c.put(ctx, pc, &req, cred, lim, prog)
	}
	if err == nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	if c.Log != nil {
		c.Log.Info("transfer finished", "protocol", req.Protocol, "direction", req.Direction,
			"host", req.Host, "remote", req.RemotePath, "local", req.LocalPath, "bytes", n, "err", err)
	}
	if err != nil {
		return Result{Bytes: n, Duration: time.Since(start)}, wrapErr(ctx, err)
	}
	return Result{Bytes: n, Duration: time.Since(start)}, nil
}

func wrapErr(ctx context.Context, err error) error {
	if ce, ok := err.(*contracts.Error); ok {
		return ce
	}
	if ctx.Err() == context.DeadlineExceeded {
		return contracts.Errf(contracts.ErrUnavailable, "transfer timed out")
	}
	if ctx.Err() == context.Canceled {
		return context.Canceled
	}
	return &contracts.Error{Code: contracts.ErrUnavailable, Message: err.Error()}
}

func (c *Client) get(ctx context.Context, pc protoClient, req *Request, cred Credential, lim *Limiter, prog *Progress) (int64, error) {
	rc, size, err := pc.open(ctx, req, cred)
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	if size >= 0 {
		prog.SetTotal(size)
	}
	n, err := c.Store.Save(ctx, req.LocalPath, &meterReader{ctx: ctx, r: rc, lim: lim, prog: prog}, req.Overwrite)
	if err != nil {
		return n, err
	}
	if size >= 0 && n != size {
		return n, contracts.Errf(contracts.ErrUnavailable, fmt.Sprintf("short transfer: got %d of %d bytes", n, size))
	}
	// Let the protocol report trailing errors (e.g. scp status byte).
	if cerr := rc.Close(); cerr != nil {
		return n, cerr
	}
	return n, nil
}

func (c *Client) put(ctx context.Context, pc protoClient, req *Request, cred Credential, lim *Limiter, prog *Progress) (int64, error) {
	rc, size, err := c.Store.Open(ctx, req.LocalPath)
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	prog.SetTotal(size)
	mr := &meterReader{ctx: ctx, r: rc, lim: lim, prog: prog}
	if err := pc.store(ctx, req, cred, mr, size); err != nil {
		return prog.Done(), err
	}
	return prog.Done(), nil
}

// protoClient is implemented per protocol.
type protoClient interface {
	// open returns a reader for the remote file and its size (-1 unknown).
	// Close must be idempotent and report protocol-level errors.
	open(ctx context.Context, req *Request, cred Credential) (io.ReadCloser, int64, error)
	store(ctx context.Context, req *Request, cred Credential, r io.Reader, size int64) error
}

// onceCloser makes Close idempotent, returning the first result.
type onceCloser struct {
	io.Reader
	close func() error
	done  bool
	err   error
}

func (o *onceCloser) Close() error {
	if !o.done {
		o.done = true
		o.err = o.close()
	}
	return o.err
}
