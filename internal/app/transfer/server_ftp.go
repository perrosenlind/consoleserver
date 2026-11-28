package transfer

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ftpServer is a small, passive-mode-only FTP/FTPS server (RFC 959, 2228,
// 2428, 3659 subset). It is implemented in-tree because the available
// libraries bind passive data sockets on all interfaces; here the data
// listener binds the control connection's local IP and only accepts the
// control connection's peer (no FTP bounce / data theft). Active mode
// (PORT/EPRT) is not supported.
type ftpServer struct {
	b     *base
	tls   *tls.Config
	mu    sync.Mutex
	lns   []net.Listener
	conns map[net.Conn]struct{}
	wg    sync.WaitGroup
	done  chan struct{}
}

const ftpMaxLine = 4096

// ftpDataTimeout bounds waiting for the passive data connection.
var ftpDataTimeout = 15 * time.Second

func (s *ftpServer) listen(_ context.Context, addrs []string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns = map[net.Conn]struct{}{}
	s.done = make(chan struct{})
	cfg := s.b.cfg
	if cfg.Protocol != SrvFTP || cfg.TLSCertFile != "" {
		cert, err := loadOrCreateCert(cfg, s.b.deps.stateDir)
		if err != nil {
			return nil, err
		}
		s.tls = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
			ClientSessionCache: tls.NewLRUClientSessionCache(32)}
	}
	var got []string
	for _, a := range addrs {
		ln, err := net.Listen("tcp", a)
		if err != nil {
			return nil, bindHint(a, err)
		}
		if cfg.Protocol == SrvFTPSImplicit {
			ln = tls.NewListener(ln, s.tls)
		}
		s.lns = append(s.lns, ln)
		got = append(got, ln.Addr().String())
		s.wg.Add(1)
		go s.accept(ln)
	}
	return got, nil
}

func (s *ftpServer) accept(ln net.Listener) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-s.done:
				return
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		if !s.b.acquire() {
			fmt.Fprintf(c, "421 Too many connections\r\n")
			c.Close()
			continue
		}
		s.mu.Lock()
		s.conns[c] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.b.release()
			sess := &ftpSession{s: s, ctrl: c, cwd: "/"}
			if _, ok := c.(*tls.Conn); ok {
				sess.tlsCtrl = true
			}
			sess.serve()
			c.Close()
			s.mu.Lock()
			delete(s.conns, c)
			s.mu.Unlock()
		}()
	}
}

func (s *ftpServer) shutdown(_ context.Context) error {
	s.mu.Lock()
	if s.done != nil {
		close(s.done)
	}
	for _, ln := range s.lns {
		ln.Close()
	}
	for c := range s.conns {
		c.Close()
	}
	s.lns = nil
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}

type ftpSession struct {
	s       *ftpServer
	ctrl    net.Conn
	r       *bufio.Reader
	w       *bufio.Writer
	user    *ServerUser
	pending string // USER given, awaiting PASS
	authed  bool
	cwd     string
	tlsCtrl bool
	protP   bool
	pasv    net.Listener
	rnfr    string
}

func (c *ftpSession) reply(code int, msg string) {
	fmt.Fprintf(c.w, "%d %s\r\n", code, msg)
	c.w.Flush()
}

func (c *ftpSession) idle() {
	_ = c.ctrl.SetDeadline(time.Now().Add(time.Duration(c.s.b.cfg.IdleTimeout)))
}

func (c *ftpSession) readLine() (string, error) {
	var sb strings.Builder
	for {
		frag, isPrefix, err := c.r.ReadLine()
		if err != nil {
			return "", err
		}
		sb.Write(frag)
		if sb.Len() > ftpMaxLine {
			return "", errors.New("line too long")
		}
		if !isPrefix {
			return sb.String(), nil
		}
	}
}

func (c *ftpSession) serve() {
	c.r = bufio.NewReaderSize(c.ctrl, 1024)
	c.w = bufio.NewWriter(c.ctrl)
	defer c.closePasv()
	c.idle()
	c.reply(220, "csd file transfer service ready")
	for {
		c.idle()
		line, err := c.readLine()
		if err != nil {
			return
		}
		cmd, arg, _ := strings.Cut(line, " ")
		cmd = strings.ToUpper(strings.TrimSpace(cmd))
		if !c.handle(cmd, arg) {
			return
		}
	}
}

func (c *ftpSession) requireTLS() bool {
	return c.s.b.cfg.Protocol == SrvFTPS && !c.tlsCtrl
}

// handle executes one command; false ends the session.
func (c *ftpSession) handle(cmd, arg string) bool {
	switch cmd {
	case "QUIT":
		c.reply(221, "Goodbye")
		return false
	case "NOOP":
		c.reply(200, "OK")
		return true
	case "AUTH":
		if c.s.tls == nil || c.tlsCtrl {
			c.reply(502, "TLS not available")
			return true
		}
		if u := strings.ToUpper(arg); u != "TLS" && u != "SSL" && u != "TLS-C" {
			c.reply(504, "Unsupported AUTH type")
			return true
		}
		c.reply(234, "AUTH TLS successful")
		tc := tls.Server(c.ctrl, c.s.tls)
		if err := tc.Handshake(); err != nil {
			return false
		}
		c.s.mu.Lock()
		delete(c.s.conns, c.ctrl)
		c.s.conns[tc] = struct{}{}
		c.s.mu.Unlock()
		c.ctrl, c.tlsCtrl = tc, true
		c.r = bufio.NewReaderSize(tc, 1024)
		c.w = bufio.NewWriter(tc)
		return true
	case "FEAT":
		feats := []string{"EPSV", "PASV", "SIZE", "MDTM", "MLST type*;size*;modify*;", "UTF8"}
		if c.s.tls != nil {
			feats = append(feats, "AUTH TLS", "PBSZ", "PROT")
		}
		fmt.Fprintf(c.w, "211-Features:\r\n")
		for _, f := range feats {
			fmt.Fprintf(c.w, " %s\r\n", f)
		}
		c.reply(211, "End")
		return true
	case "SYST":
		c.reply(215, "UNIX Type: L8")
		return true
	case "USER":
		if c.requireTLS() {
			c.reply(530, "TLS required (AUTH TLS)")
			return true
		}
		c.authed, c.user, c.pending = false, nil, arg
		if (arg == "anonymous" || arg == "ftp") && c.s.b.cfg.Anonymous {
			c.reply(331, "Anonymous login ok, send any password")
			return true
		}
		c.reply(331, "Password required")
		return true
	case "PASS":
		if c.pending == "" {
			c.reply(503, "Send USER first")
			return true
		}
		user := c.pending
		c.pending = ""
		if (user == "anonymous" || user == "ftp") && c.s.b.cfg.Anonymous {
			c.user = &ServerUser{Username: "anonymous", ReadOnly: true}
			c.authed = true
			c.reply(230, "Logged in")
			return true
		}
		u, ok := c.s.b.authPassword(context.Background(), user, arg)
		if !ok {
			time.Sleep(200 * time.Millisecond) // slow down guessing
			c.reply(530, "Login incorrect")
			return true
		}
		c.user, c.authed = u, true
		c.reply(230, "Logged in")
		return true
	case "OPTS":
		if strings.EqualFold(strings.TrimSpace(arg), "UTF8 ON") {
			c.reply(200, "UTF8 enabled")
		} else {
			c.reply(501, "Option not understood")
		}
		return true
	case "PBSZ":
		if !c.tlsCtrl {
			c.reply(503, "PBSZ requires TLS")
			return true
		}
		c.reply(200, "PBSZ=0")
		return true
	case "PROT":
		if !c.tlsCtrl {
			c.reply(503, "PROT requires TLS")
			return true
		}
		switch strings.ToUpper(arg) {
		case "P":
			c.protP = true
		case "C":
			if c.s.b.cfg.Protocol != SrvFTP {
				c.reply(534, "Clear data channel not allowed")
				return true
			}
			c.protP = false
		default:
			c.reply(504, "Unsupported protection level")
			return true
		}
		c.reply(200, "OK")
		return true
	}
	if !c.authed {
		c.reply(530, "Not logged in")
		return true
	}
	switch cmd {
	case "PWD", "XPWD":
		c.reply(257, `"`+strings.ReplaceAll(c.cwd, `"`, `""`)+`" is the current directory`)
	case "CWD", "XCWD":
		c.cd(arg)
	case "CDUP", "XCUP":
		c.cd("..")
	case "TYPE":
		switch strings.ToUpper(strings.TrimSpace(arg)) {
		case "I", "L 8", "A", "A N":
			c.reply(200, "Type set")
		default:
			c.reply(504, "Unsupported type")
		}
	case "MODE":
		if strings.EqualFold(arg, "S") {
			c.reply(200, "OK")
		} else {
			c.reply(504, "Only stream mode")
		}
	case "STRU":
		if strings.EqualFold(arg, "F") {
			c.reply(200, "OK")
		} else {
			c.reply(504, "Only file structure")
		}
	case "PASV":
		c.passive(false)
	case "EPSV":
		if strings.EqualFold(arg, "ALL") {
			c.reply(200, "OK")
			return true
		}
		c.passive(true)
	case "PORT", "EPRT":
		c.reply(502, "Active mode not supported; use passive mode")
	case "LIST", "NLST", "MLSD":
		c.list(cmd, arg)
	case "MLST":
		c.mlst(arg)
	case "SIZE":
		c.size(arg)
	case "MDTM":
		c.mdtm(arg)
	case "RETR":
		c.retr(arg)
	case "STOR":
		c.stor(arg)
	case "DELE":
		c.mutate(arg, func(rel string) error {
			fi, err := c.s.b.root.r.Lstat(rel)
			if err != nil {
				return err
			}
			if fi.IsDir() {
				return errors.New("is a directory")
			}
			return c.s.b.root.r.Remove(rel)
		}, 250, "File deleted")
	case "MKD", "XMKD":
		c.mutate(arg, func(rel string) error { return c.s.b.root.r.Mkdir(rel, 0o750) }, 257, "Directory created")
	case "RMD", "XRMD":
		c.mutate(arg, func(rel string) error { return c.s.b.root.r.Remove(rel) }, 250, "Directory removed")
	case "RNFR":
		if !c.s.b.canWrite(c.user) {
			c.reply(550, "Permission denied")
			return true
		}
		rel, err := c.path(arg)
		if err == nil {
			_, err = c.s.b.root.r.Lstat(rel)
		}
		if err != nil {
			c.reply(550, "No such file")
			return true
		}
		c.rnfr = rel
		c.reply(350, "Ready for RNTO")
	case "RNTO":
		if c.rnfr == "" {
			c.reply(503, "Send RNFR first")
			return true
		}
		from := c.rnfr
		c.rnfr = ""
		c.mutate(arg, func(rel string) error {
			if _, err := c.s.b.root.r.Lstat(rel); err == nil {
				return fs.ErrExist
			}
			return c.s.b.root.r.Rename(from, rel)
		}, 250, "Renamed")
	case "REST":
		if strings.TrimSpace(arg) == "0" {
			c.reply(350, "Restarting at 0")
		} else {
			c.reply(502, "Restart not supported")
		}
	case "ALLO":
		c.reply(202, "No storage allocation necessary")
	default:
		c.reply(502, "Command not implemented")
	}
	return true
}

func (c *ftpSession) path(arg string) (string, error) {
	p := arg
	if !strings.HasPrefix(p, "/") {
		p = path.Join(c.cwd, p)
	}
	return c.s.b.root.rel(p)
}

func (c *ftpSession) cd(arg string) {
	rel, err := c.path(arg)
	if err != nil {
		c.reply(550, "No such directory")
		return
	}
	fi, err := c.s.b.root.r.Stat(rel)
	if err != nil || !fi.IsDir() {
		c.reply(550, "No such directory")
		return
	}
	if rel == "." {
		c.cwd = "/"
	} else {
		c.cwd = "/" + rel
	}
	c.reply(250, "Directory changed to "+c.cwd)
}

func (c *ftpSession) mutate(arg string, f func(rel string) error, code int, msg string) {
	if !c.s.b.canWrite(c.user) {
		c.reply(550, "Permission denied")
		return
	}
	rel, err := c.path(arg)
	if err != nil || rel == "." {
		c.reply(550, "Invalid path")
		return
	}
	if err := f(rel); err != nil {
		c.reply(550, "Operation failed")
		return
	}
	c.reply(code, msg)
}

func (c *ftpSession) closePasv() {
	if c.pasv != nil {
		c.pasv.Close()
		c.pasv = nil
	}
}

// passive opens a data listener on the control connection's local IP.
func (c *ftpSession) passive(extended bool) {
	c.closePasv()
	local := c.ctrl.LocalAddr().(*net.TCPAddr)
	if !extended && local.IP.To4() == nil {
		c.reply(522, "Use EPSV for IPv6")
		return
	}
	pr := c.s.b.cfg.PassivePorts
	var ln net.Listener
	var err error
	if pr == [2]int{} {
		ln, err = net.Listen("tcp", net.JoinHostPort(local.IP.String(), "0"))
	} else {
		n := pr[1] - pr[0] + 1
		start := rand.IntN(n)
		for i := 0; i < n && i < 64; i++ {
			port := pr[0] + (start+i)%n
			ln, err = net.Listen("tcp", net.JoinHostPort(local.IP.String(), strconv.Itoa(port)))
			if err == nil {
				break
			}
		}
	}
	if err != nil || ln == nil {
		c.reply(425, "Cannot open passive connection")
		return
	}
	c.pasv = ln
	port := ln.Addr().(*net.TCPAddr).Port
	if extended {
		c.reply(229, fmt.Sprintf("Entering Extended Passive Mode (|||%d|)", port))
		return
	}
	ip := local.IP.To4()
	c.reply(227, fmt.Sprintf("Entering Passive Mode (%d,%d,%d,%d,%d,%d)", ip[0], ip[1], ip[2], ip[3], port>>8, port&0xff))
}

// dataConn accepts the data connection from the control peer only.
func (c *ftpSession) dataConn() (net.Conn, error) {
	if c.pasv == nil {
		return nil, errors.New("no passive listener")
	}
	if c.s.b.cfg.Protocol != SrvFTP && !c.protP {
		c.closePasv()
		return nil, errors.New("PROT P required")
	}
	ln := c.pasv
	c.pasv = nil
	defer ln.Close()
	peer := c.ctrl.RemoteAddr().(*net.TCPAddr).IP
	if tl, ok := ln.(*net.TCPListener); ok {
		_ = tl.SetDeadline(time.Now().Add(ftpDataTimeout))
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return nil, err
		}
		if !conn.RemoteAddr().(*net.TCPAddr).IP.Equal(peer) {
			conn.Close() // foreign peer: ignore
			continue
		}
		return conn, nil
	}
}

// secureData wraps an accepted data connection in TLS (PROT P). Must run
// after the 150 reply: clients start the handshake lazily.
func (c *ftpSession) secureData(conn net.Conn) (net.Conn, error) {
	idle := time.Duration(c.s.b.cfg.IdleTimeout)
	if !c.protP {
		return &idleConn{Conn: conn, idle: idle}, nil
	}
	tc := tls.Server(conn, c.s.tls)
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tc.Handshake(); err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return &idleConn{Conn: tc, idle: idle}, nil
}

func (c *ftpSession) withData(f func(net.Conn) error, okMsg string) {
	_ = c.ctrl.SetDeadline(time.Time{}) // transfers may outlast the idle timer
	raw, err := c.dataConn()
	if err != nil {
		c.reply(425, "Cannot open data connection")
		f(nil)
		return
	}
	c.reply(150, "Opening data connection")
	dc, err := c.secureData(raw)
	if err != nil {
		c.reply(425, "Cannot secure data connection")
		f(nil)
		return
	}
	err = f(dc)
	cerr := dc.Close()
	if err == nil {
		err = cerr
	}
	if err != nil {
		var ce *contracts.Error
		if errors.As(err, &ce) && ce.Code == contracts.ErrResourceLimit {
			c.reply(552, ce.Message)
			return
		}
		c.reply(426, "Transfer aborted")
		return
	}
	c.reply(226, okMsg)
}

func mlsxFacts(fi fs.FileInfo) string {
	typ := "file"
	if fi.IsDir() {
		typ = "dir"
	}
	return fmt.Sprintf("type=%s;size=%d;modify=%s; %s", typ, fi.Size(), fi.ModTime().UTC().Format("20060102150405"), fi.Name())
}

func lsLine(fi fs.FileInfo) string {
	mode := fi.Mode().String()
	if len(mode) > 10 {
		mode = mode[len(mode)-10:]
	}
	if fi.IsDir() {
		mode = "d" + mode[1:]
	}
	return fmt.Sprintf("%s 1 csd csd %12d %s %s", mode, fi.Size(), fi.ModTime().UTC().Format("Jan _2 15:04"), fi.Name())
}

func (c *ftpSession) list(cmd, arg string) {
	// Strip ls-style flags ("LIST -la").
	fields := strings.Fields(arg)
	var target string
	for _, f := range fields {
		if !strings.HasPrefix(f, "-") {
			target = f
		}
	}
	rel, err := c.path(target)
	if err != nil {
		c.reply(550, "No such directory")
		return
	}
	fi, err := c.s.b.root.r.Stat(rel)
	if err != nil {
		c.reply(550, "No such file or directory")
		return
	}
	var infos []fs.FileInfo
	if fi.IsDir() {
		d, err := c.s.b.root.r.Open(rel)
		if err != nil {
			c.reply(550, "Cannot open directory")
			return
		}
		ents, _ := d.ReadDir(5000)
		d.Close()
		sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
		for _, e := range ents {
			if hidden(e.Name()) {
				continue
			}
			if info, err := c.s.b.root.r.Stat(path.Join(rel, e.Name())); err == nil {
				infos = append(infos, info)
			}
		}
	} else if cmd == "MLSD" {
		c.reply(501, "Not a directory")
		return
	} else {
		infos = []fs.FileInfo{fi}
	}
	c.withData(func(dc net.Conn) error {
		if dc == nil {
			return nil
		}
		bw := bufio.NewWriter(dc)
		for _, info := range infos {
			switch cmd {
			case "MLSD":
				fmt.Fprintf(bw, "%s\r\n", mlsxFacts(info))
			case "NLST":
				fmt.Fprintf(bw, "%s\r\n", info.Name())
			default:
				fmt.Fprintf(bw, "%s\r\n", lsLine(info))
			}
		}
		return bw.Flush()
	}, "Transfer complete")
}

func (c *ftpSession) mlst(arg string) {
	rel, err := c.path(arg)
	var fi fs.FileInfo
	if err == nil {
		fi, err = c.s.b.root.r.Stat(rel)
	}
	if err != nil {
		c.reply(550, "No such file")
		return
	}
	fmt.Fprintf(c.w, "250-Listing\r\n %s\r\n", mlsxFacts(fi))
	c.reply(250, "End")
}

func (c *ftpSession) regular(arg string) (string, fs.FileInfo, bool) {
	rel, err := c.path(arg)
	if err != nil {
		c.reply(550, "No such file")
		return "", nil, false
	}
	fi, err := c.s.b.root.r.Stat(rel)
	if err != nil || !fi.Mode().IsRegular() {
		c.reply(550, "No such file")
		return "", nil, false
	}
	return rel, fi, true
}

func (c *ftpSession) size(arg string) {
	if _, fi, ok := c.regular(arg); ok {
		c.reply(213, strconv.FormatInt(fi.Size(), 10))
	}
}

func (c *ftpSession) mdtm(arg string) {
	if _, fi, ok := c.regular(arg); ok {
		c.reply(213, fi.ModTime().UTC().Format("20060102150405"))
	}
}

func (c *ftpSession) retr(arg string) {
	rel, _, ok := c.regular(arg)
	if !ok {
		return
	}
	f, err := c.s.b.root.r.Open(rel)
	if err != nil {
		c.reply(550, "Cannot open file")
		return
	}
	defer f.Close()
	c.s.b.downloads.Add(1)
	c.withData(func(dc net.Conn) error {
		if dc == nil {
			return nil
		}
		_, err := io.Copy(dc, f)
		return err
	}, "Transfer complete")
}

func (c *ftpSession) stor(arg string) {
	if !c.s.b.canWrite(c.user) {
		c.reply(550, "Permission denied")
		return
	}
	rel, err := c.path(arg)
	if err != nil || rel == "." {
		c.reply(553, "Invalid file name")
		return
	}
	up, err := c.s.b.root.create(rel, c.s.b.cfg.MaxFileSize, c.s.b.quota)
	if err != nil {
		c.reply(553, "Cannot create file")
		return
	}
	c.withData(func(dc net.Conn) error {
		if dc == nil {
			up.Abort()
			return nil
		}
		if _, err := io.Copy(up, dc); err != nil {
			up.Abort()
			return err
		}
		if err := up.Commit(); err != nil {
			return err
		}
		c.s.b.uploads.Add(1)
		return nil
	}, "Transfer complete")
}
