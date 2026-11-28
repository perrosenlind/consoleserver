// Command csd-agent is the privileged Host Agent (docs/01-architecture.md,
// ADR-001): it owns every serial/pty FD, USB discovery/hotplug and host
// health, and serves the internal /agent/v1 API over mTLS.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/events"
	"github.com/perrosenlind/consoleserver/internal/agent/health"
	"github.com/perrosenlind/consoleserver/internal/agent/portmgr"
	"github.com/perrosenlind/consoleserver/internal/agent/ptyhost"
	"github.com/perrosenlind/consoleserver/internal/agent/serialport"
	"github.com/perrosenlind/consoleserver/internal/agent/server"
	"github.com/perrosenlind/consoleserver/internal/agent/usb"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stderr, nil); err != nil {
		fmt.Fprintln(os.Stderr, "csd-agent:", err)
		os.Exit(1)
	}
}

type flags struct {
	listen, ringSize, sysfsRoot, devRoot, procRoot string
	insecureDev                                    bool
	tlsCert, tlsKey, clientCA                      string
	shellUser                                      string
	allowRootShell                                 bool
	includePlatform, storagePaths                  string
	logLevel, config                               string
	rescan, healthEvery                            time.Duration
	maxStreams                                     int
}

func parseFlags(args []string, out io.Writer) (*flags, error) {
	f := &flags{}
	fs := flag.NewFlagSet("csd-agent", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&f.listen, "listen", "127.0.0.1:7443", "listen address (internal mTLS API)")
	fs.StringVar(&f.ringSize, "ring-size", "1MiB", "per-port ring size (bytes, KiB, MiB)")
	fs.StringVar(&f.sysfsRoot, "sysfs-root", "/sys", "sysfs root (tests/containers)")
	fs.StringVar(&f.devRoot, "dev-root", "/dev", "device node root")
	fs.StringVar(&f.procRoot, "proc-root", "/proc", "procfs root")
	fs.BoolVar(&f.insecureDev, "insecure-dev", false, "DEV ONLY: plain HTTP without authentication, loopback only")
	fs.StringVar(&f.tlsCert, "tls-cert", "", "server certificate (PEM)")
	fs.StringVar(&f.tlsKey, "tls-key", "", "server key (PEM)")
	fs.StringVar(&f.clientCA, "client-ca", "", "CA bundle for verifying client certificates (PEM)")
	fs.StringVar(&f.shellUser, "shell-user", ptyhost.DefaultUser, "account for local shell sessions")
	fs.BoolVar(&f.allowRootShell, "allow-root-shell", false, "permit root local shells")
	fs.StringVar(&f.includePlatform, "include-platform", "", "comma-separated platform ttys to expose (e.g. ttyAMA0)")
	fs.StringVar(&f.storagePaths, "storage-paths", "/,/var/lib/csd", "comma-separated paths for storage health")
	fs.StringVar(&f.logLevel, "log-level", envOr("CSD_LOG_LEVEL", "info"), "debug|info|warn|error")
	fs.StringVar(&f.config, "config", os.Getenv("CSD_CONFIG"), "config file (not yet wired; flags apply)")
	fs.DurationVar(&f.rescan, "rescan", 10*time.Second, "USB periodic rescan interval")
	fs.DurationVar(&f.healthEvery, "health-interval", 10*time.Second, "health sampling interval")
	fs.IntVar(&f.maxStreams, "max-streams", 32, "max concurrent port streams")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	return f, nil
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// parseSize parses "1048576", "512KiB", "1MiB", "1GiB" (also KB/MB/K/M as binary units).
func parseSize(s string) (int, error) {
	s = strings.TrimSpace(s)
	mult := 1
	for _, u := range []struct {
		suf string
		m   int
	}{{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10},
		{"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(s, u.suf) {
			s, mult = strings.TrimSpace(strings.TrimSuffix(s, u.suf)), u.m
			break
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	if n > (1<<31-1)/mult {
		return 0, fmt.Errorf("size %q too large", s)
	}
	return n * mult, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// isLoopback reports whether addr (host:port) binds only to loopback.
func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// buildTLS returns a TLS 1.3 server config requiring verified client certs.
func buildTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	if certFile == "" || keyFile == "" || caFile == "" {
		return nil, errors.New("--tls-cert, --tls-key and --client-ca are required (or --insecure-dev on loopback for development)")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server cert: %w", err)
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("client CA: no certificates found")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}, nil
}

func newLogger(level string, w io.Writer) (*slog.Logger, error) {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("invalid log level %q", level)
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: l})).With("component", "agent"), nil
}

// usbService adapts the monitor + identifier to server.USB.
type usbService struct {
	mon *usb.Monitor
	id  *usb.Identifier
}

func (u usbService) Topology() contracts.USBNode { return u.mon.Topology() }
func (u usbService) CheckIdentify(path string) error {
	_, err := u.id.Check(path)
	return err
}
func (u usbService) Identify(ctx context.Context, path string, d time.Duration) error {
	return u.id.Identify(ctx, path, d)
}

// run starts the agent and blocks until ctx is done. ready (optional)
// receives the bound address once listening.
func run(ctx context.Context, args []string, stderr io.Writer, ready chan<- string) error {
	f, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}
	log, err := newLogger(f.logLevel, stderr)
	if err != nil {
		return err
	}
	ring, err := parseSize(f.ringSize)
	if err != nil {
		return fmt.Errorf("--ring-size: %w", err)
	}
	if f.config != "" {
		log.Warn("--config is not wired yet; using flags only", "config", f.config)
	}

	var tlsCfg *tls.Config
	var authz server.Authorizer
	if f.insecureDev {
		if !isLoopback(f.listen) {
			return fmt.Errorf("--insecure-dev refuses non-loopback listen address %q", f.listen)
		}
		for i := 0; i < 3; i++ {
			log.Warn("INSECURE DEV MODE: plain HTTP, NO authentication or authorization. Never use in production.", "listen", f.listen)
		}
	} else {
		if tlsCfg, err = buildTLS(f.tlsCert, f.tlsKey, f.clientCA); err != nil {
			return err
		}
		authz = server.IdentityAuthorizer()
	}

	evlog := events.New(events.DefaultCapacity)
	emit := func(typ, key string, data map[string]any) { evlog.Emit(typ, key, data) }

	scanner := &usb.Scanner{SysRoot: f.sysfsRoot, DevRoot: f.devRoot, IncludePlatform: splitList(f.includePlatform)}
	mon := &usb.Monitor{Scanner: scanner, Emit: emit, Rescan: f.rescan, Logger: log.With("sub", "usb")}
	ports := portmgr.New(portmgr.Options{
		Opener:   func(dev string, s contracts.SerialSettings) (portmgr.Conn, error) { return serialport.Open(dev, s) },
		Resolver: mon.Resolve, Lister: mon.PortInfos, OnEvent: emit,
		Logger: log.With("sub", "ports"), RingSize: ring,
	})
	mon.OnChange = func([]usb.Adapter) { ports.KickAll() }
	ident := &usb.Identifier{Scanner: scanner, Adapters: mon.Adapters, OnStart: mon.IdentifyStart, OnEnd: mon.IdentifyEnd}
	hc := &health.Collector{ProcRoot: f.procRoot, SysRoot: f.sysfsRoot, StoragePaths: splitList(f.storagePaths),
		Emit: emit, Logger: log.With("sub", "health")}
	ptys := ptyhost.New(ptyhost.Config{User: f.shellUser, AllowRoot: f.allowRootShell, RingSize: ring}, ports, log.With("sub", "pty"))

	srv := server.New(server.Options{
		Ports: ports, Events: evlog, USB: usbService{mon, ident}, PTY: ptys, Health: hc,
		TLS: tlsCfg, Authorizer: authz, Logger: log.With("sub", "http"), Version: version, MaxStreams: f.maxStreams,
	})

	ln, err := net.Listen("tcp", f.listen)
	if err != nil {
		return err
	}
	log.Info("csd-agent starting", "version", version, "listen", ln.Addr().String(), "tls", tlsCfg != nil, "ring_size", ring)

	bg, cancelBG := context.WithCancel(ctx)
	done := make(chan struct{}, 2)
	go func() { _ = mon.Run(bg); done <- struct{}{} }()
	go func() { hc.Run(bg, f.healthEvery); done <- struct{}{} }()
	if ready != nil {
		ready <- ln.Addr().String()
	}
	err = srv.Serve(ctx, ln)
	cancelBG()
	<-done
	<-done
	ports.CloseAll()
	log.Info("csd-agent stopped")
	if errors.Is(err, net.ErrClosed) {
		err = nil
	}
	return err
}
