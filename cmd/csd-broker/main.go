// Command csd-broker is the session broker (docs/01-architecture.md §2,
// ADR-001..004): it owns logical sessions, TX arbitration, configuration
// locks, logging and Serial-over-IP, and talks to csd-agent over mTLS.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/api"
	"github.com/perrosenlind/consoleserver/internal/broker/backend"
	"github.com/perrosenlind/consoleserver/internal/broker/backend/agentclient"
	"github.com/perrosenlind/consoleserver/internal/broker/logwriter"
	"github.com/perrosenlind/consoleserver/internal/broker/netterm"
	"github.com/perrosenlind/consoleserver/internal/broker/session"
	"github.com/perrosenlind/consoleserver/internal/broker/sol"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stderr, nil); err != nil {
		fmt.Fprintln(os.Stderr, "csd-broker:", err)
		os.Exit(1)
	}
}

type solFlag []solSpec

type solSpec struct {
	adapter string
	proto   sol.Protocol
	addr    string
	max     int
}

func (s *solFlag) String() string { return fmt.Sprint(len(*s), " listeners") }

// Set parses "adapter=ID,proto=raw|rfc2217,addr=HOST:PORT[,max=N]".
func (s *solFlag) Set(v string) error {
	spec := solSpec{proto: sol.ProtoRaw}
	for _, kv := range strings.Split(v, ",") {
		k, val, ok := strings.Cut(kv, "=")
		if !ok {
			return fmt.Errorf("bad --sol element %q", kv)
		}
		switch k {
		case "adapter":
			spec.adapter = val
		case "proto":
			spec.proto = sol.Protocol(val)
		case "addr":
			spec.addr = val
		case "max":
			n, err := strconv.Atoi(val)
			if err != nil || n <= 0 {
				return fmt.Errorf("bad --sol max %q", val)
			}
			spec.max = n
		default:
			return fmt.Errorf("unknown --sol key %q", k)
		}
	}
	if spec.adapter == "" || spec.addr == "" {
		return errors.New("--sol needs adapter= and addr=")
	}
	*s = append(*s, spec)
	return nil
}

type options struct {
	listen, agentURL, stateDir, logLevel, knownHosts, config string
	insecureDev, showVersion                                 bool
	ringBytes                                                int
	lockTTL                                                  time.Duration
	sol                                                      solFlag
}

func parseFlags(args []string, stderr io.Writer) (*options, error) {
	o := &options{}
	fs := flag.NewFlagSet("csd-broker", flag.ContinueOnError)
	fs.SetOutput(stderr)
	state := os.Getenv("CSD_STATE_DIR")
	if state == "" {
		state = "/var/lib/csd"
	}
	lvl := os.Getenv("CSD_LOG_LEVEL")
	if lvl == "" {
		lvl = "info"
	}
	fs.StringVar(&o.listen, "listen", "127.0.0.1:7444", "internal API listen address (mTLS)")
	fs.StringVar(&o.agentURL, "agent-url", "https://127.0.0.1:7443", "host agent base URL")
	fs.StringVar(&o.stateDir, "state-dir", state, "state directory (logs, pki, known_hosts)")
	fs.StringVar(&o.config, "config", os.Getenv("CSD_CONFIG"), "config file (reserved; flags are authoritative until the config package lands)")
	fs.StringVar(&o.logLevel, "log-level", lvl, "debug|info|warn|error")
	fs.StringVar(&o.knownHosts, "known-hosts", "", "SSH known_hosts (default <state-dir>/ssh/known_hosts)")
	fs.BoolVar(&o.insecureDev, "insecure-dev", false, "plain HTTP without mTLS; only allowed on loopback (development)")
	fs.BoolVar(&o.showVersion, "version", false, "print version and exit")
	fs.IntVar(&o.ringBytes, "session-ring", 256<<10, "per-session ring size in bytes")
	fs.DurationVar(&o.lockTTL, "lock-ttl", 30*time.Second, "default configuration lock TTL")
	fs.Var(&o.sol, "sol", "Serial-over-IP listener adapter=ID,proto=raw|rfc2217,addr=HOST:PORT[,max=N] (repeatable)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if o.knownHosts == "" {
		o.knownHosts = filepath.Join(o.stateDir, "ssh", "known_hosts")
	}
	return o, nil
}

func isLoopback(hostport string) bool {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		h = hostport
	}
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func newLogger(level string, w io.Writer) *slog.Logger {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		l = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: l})).With("service", "csd-broker")
}

// noCredentials is used until the app's secrets service is wired in: SSH
// sessions can only authenticate with what the profile alone provides.
type noCredentials struct{}

func (noCredentials) Credentials(context.Context, contracts.SessionKind, string, netterm.Profile) (netterm.Credentials, error) {
	return netterm.Credentials{}, nil
}

func netDialer(hostKeys netterm.HostKeyPolicy, creds netterm.CredentialProvider, log *slog.Logger) session.NetDialer {
	return func(ctx context.Context, req contracts.OpenSessionRequest) (backend.Endpoint, error) {
		prof, err := netterm.ParseTarget(req.Kind, req.Target)
		if err != nil {
			return nil, err
		}
		if req.Kind == contracts.KindTelnet {
			return netterm.DialTelnet(ctx, netterm.TelnetOptions{Profile: prof, Cols: req.Cols, Rows: req.Rows, Logger: log})
		}
		return netterm.DialSSH(ctx, netterm.SSHOptions{Profile: prof, Kind: req.Kind, Target: req.Target, Creds: creds, HostKeys: hostKeys, Cols: req.Cols, Rows: req.Rows, Logger: log})
	}
}

// run starts the broker and blocks until ctx is cancelled. onReady (tests)
// receives the bound API address.
func run(ctx context.Context, args []string, stderr io.Writer, onReady func(net.Addr)) error {
	o, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}
	if o.showVersion {
		fmt.Fprintln(stderr, "csd-broker", version)
		return nil
	}
	log := newLogger(o.logLevel, stderr)

	var srvTLS, agentTLS *tls.Config
	if o.insecureDev {
		if !isLoopback(o.listen) {
			return fmt.Errorf("--insecure-dev requires a loopback --listen address (got %s)", o.listen)
		}
		if u, err := url.Parse(o.agentURL); err != nil || (u.Scheme == "http" && !isLoopback(u.Host)) {
			return fmt.Errorf("--insecure-dev requires a loopback agent URL (got %s)", o.agentURL)
		}
		log.Warn("running WITHOUT mTLS (--insecure-dev); development only")
	} else {
		p := brokerPKI(o.stateDir)
		if srvTLS, err = serverTLS(p); err != nil {
			return fmt.Errorf("server TLS: %w", err)
		}
		if agentTLS, err = clientTLS(p, "agent"); err != nil {
			return fmt.Errorf("agent TLS: %w", err)
		}
	}
	agent, err := agentclient.New(o.agentURL, agentTLS)
	if err != nil {
		return err
	}
	hostKeys, err := netterm.NewTOFU(o.knownHosts)
	if err != nil {
		return fmt.Errorf("known_hosts: %w", err)
	}
	logDir := filepath.Join(o.stateDir, "logs")
	var redactor logwriter.Redactor // supplied by the app's redaction service at integration
	mgr := session.New(session.Config{
		Backend:   agent,
		NetDial:   netDialer(hostKeys, noCredentials{}, log),
		RingBytes: o.ringBytes,
		LockTTL:   o.lockTTL,
		Logs: func(sid, key string, over func(uint64)) (session.LogSink, error) {
			return logwriter.New(logwriter.Options{Dir: logDir, LogKey: key, SessionID: sid, OnOverflow: over, Redactor: redactor, Logger: log})
		},
		Logger: log,
	})
	var authz api.Authorizer = appOnly
	if o.insecureDev {
		authz = nil
	}
	srv := api.New(mgr, api.Options{Authorizer: authz, TLS: srvTLS, Version: version, Logger: log, Logs: &api.LogExporter{Dir: logDir, Lookup: mgr.SessionRecord}})

	ln, err := net.Listen("tcp", o.listen)
	if err != nil {
		mgr.Shutdown(context.Background())
		return err
	}
	log.Info("broker listening", "addr", ln.Addr().String(), "agent", o.agentURL, "tls", srvTLS != nil)

	solCtx, solCancel := context.WithCancel(ctx)
	defer solCancel()
	solDone := make(chan struct{}, len(o.sol))
	for _, spec := range o.sol {
		spec := spec
		s, err := sol.New(mgr, sol.Config{Protocol: spec.proto, Addr: spec.addr, MaxClients: spec.max, LockTTL: o.lockTTL, Logger: log,
			Session: func(ctx context.Context) (string, error) {
				sess, err := mgr.OpenSession(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: spec.adapter,
					Principal: contracts.Principal{Name: "system", Source: contracts.SourceSystem}})
				return sess.ID, err
			}})
		if err != nil {
			ln.Close()
			mgr.Shutdown(context.Background())
			return err
		}
		go func() {
			defer func() { solDone <- struct{}{} }()
			if err := s.ListenAndServe(solCtx); err != nil {
				log.Error("serial-over-IP listener failed", "adapter", spec.adapter, "addr", spec.addr, "err", err)
			}
		}()
	}
	if onReady != nil {
		onReady(ln.Addr())
	}
	serveErr := srv.Serve(ctx, ln, nil) // TLS from Options

	// Graceful shutdown: stop listeners, then sessions (flushes logs,
	// persists agent cursors; serial ports stay open in the agent).
	solCancel()
	for range o.sol {
		<-solDone
	}
	sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := mgr.Shutdown(sctx); err != nil {
		log.Warn("session shutdown incomplete", "err", err)
	}
	log.Info("broker stopped")
	if serveErr != nil && !errors.Is(serveErr, net.ErrClosed) {
		return serveErr
	}
	return nil
}
