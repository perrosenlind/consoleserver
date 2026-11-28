package recovery

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Server is the recovery web UI.
type Server struct {
	opt     Options
	log     *slog.Logger
	csrf    string
	pages   map[string]*template.Template
	net     *NetManager
	allowed map[string]bool
	auditMu sync.Mutex
	// bindRetry is the delay between bind attempts for an address that is not available yet.
	bindRetry time.Duration
}

// New prepares a Server. listeners are the addresses that will be bound (for Host checks).
func New(opt Options, listeners []Listener) (*Server, error) {
	opt.defaults()
	tok := make([]byte, 32)
	if _, err := rand.Read(tok); err != nil {
		return nil, err
	}
	s := &Server{opt: opt, log: opt.Logger.With("component", "csd-recovery"), csrf: hex.EncodeToString(tok), allowed: map[string]bool{}, bindRetry: 5 * time.Second}
	for _, h := range []string{"localhost", "127.0.0.1", "::1"} {
		s.allowed[h] = true
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		s.allowed[strings.ToLower(h)] = true
	}
	for _, l := range listeners {
		if h, _, err := net.SplitHostPort(l.Addr); err == nil {
			s.allowed[strings.ToLower(h)] = true
		}
	}
	for _, h := range opt.AllowedHosts {
		s.allowed[strings.ToLower(h)] = true
	}
	s.net = newNetManager(&s.opt, func(action, detail string) { s.audit(action, nil, detail, nil) })
	pages, err := parsePages()
	if err != nil {
		return nil, err
	}
	s.pages = pages
	return s, nil
}

// Handler returns the HTTP handler with Host/Origin/CSRF protection and security headers.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /style.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Write([]byte(css))
	})
	mux.HandleFunc("GET /{$}", s.hStatus)
	mux.HandleFunc("GET /logs", s.hLogs)
	mux.HandleFunc("GET /backups", s.hBackups)
	mux.HandleFunc("GET /update", s.hUpdate)
	mux.HandleFunc("GET /network", s.hNetwork)
	mux.HandleFunc("GET /power", s.hPower)
	mux.HandleFunc("POST /action", s.hAction)
	return s.guard(mux)
}

func (s *Server) hostAllowed(hostport string) bool {
	h := hostport
	if hh, _, err := net.SplitHostPort(hostport); err == nil {
		h = hh
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	return s.allowed[h]
}

func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cache-Control", "no-store")
		if !s.hostAllowed(r.Host) {
			http.Error(w, "misdirected request: unknown Host", http.StatusMisdirectedRequest)
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			u, err := url.Parse(o)
			if err != nil || !s.hostAllowed(u.Host) {
				http.Error(w, "forbidden: foreign Origin", http.StatusForbidden)
				return
			}
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(w, "forbidden: cross-site request", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---- pages ----

type page struct {
	Title  string
	Active string
	Mode   bool
	CSRF   string
	Flash  string
	Error  string
	Data   any
}

func (s *Server) render(w http.ResponseWriter, status int, name string, p page) {
	p.Mode, p.CSRF = s.opt.Mode, s.csrf
	if p.Active == "" {
		p.Active = name
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.pages[name].ExecuteTemplate(w, "base", p); err != nil {
		s.log.Error("render", "page", name, "err", err)
	}
}

func (s *Server) ctx(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), 30*time.Second)
}

func (s *Server) hStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := s.ctx(r)
	defer cancel()
	s.render(w, 200, "status", page{Title: "Status", Data: s.collectStatus(ctx)})
}

var dynUnitRE = regexp.MustCompile(`^csd-recovery-[a-z0-9-]{1,64}\.service$`)

func (s *Server) logUnits() []string {
	return append(slices.Clone(Units), "csd-escalate@csd-agent.service", "csd-escalate@csd-broker.service", "csd-escalate@csd-app.service")
}

func (s *Server) hLogs(w http.ResponseWriter, r *http.Request) {
	unit := r.URL.Query().Get("unit")
	if unit == "" {
		unit = Units[0]
	}
	if !slices.Contains(s.logUnits(), unit) && !dynUnitRE.MatchString(unit) {
		s.render(w, 400, "logs", page{Title: "Logs", Error: "unknown unit", Data: map[string]any{"Units": s.logUnits()}})
		return
	}
	ctx, cancel := s.ctx(r)
	defer cancel()
	out, err := s.opt.Runner.Run(ctx, "journalctl", journalArgs([]string{unit}, 200, false)...)
	text := string(out)
	if err != nil && text == "" {
		text = "journalctl: " + err.Error()
	}
	s.render(w, 200, "logs", page{Title: "Logs", Data: map[string]any{"Units": s.logUnits(), "Unit": unit, "Log": text}})
}

func (s *Server) hBackups(w http.ResponseWriter, r *http.Request) {
	bs, err := s.ListBackups()
	p := page{Title: "Restore backup", Data: bs}
	if err != nil {
		p.Error = err.Error()
	}
	s.render(w, 200, "backups", p)
}

func (s *Server) hUpdate(w http.ResponseWriter, r *http.Request) {
	cur, prev := s.versions()
	s.render(w, 200, "update", page{Title: "Roll back update", Data: map[string]string{
		"Current": cur, "Previous": prev, "LastUpgrade": readSmall(filepath.Join(s.opt.backupsDir(), "last-upgrade"))}})
}

func (s *Server) hNetwork(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := s.ctx(r)
	defer cancel()
	raw, names, err := s.net.Interfaces(ctx)
	pend, last := s.net.Pending()
	p := page{Title: "Network", Flash: last, Data: map[string]any{"Raw": raw, "Ifaces": names, "Pending": pend,
		"RevertAfter": s.opt.RevertAfter.String()}}
	if err != nil {
		p.Error = "ip: " + err.Error()
	}
	s.render(w, 200, "network", p)
}

func (s *Server) hPower(w http.ResponseWriter, r *http.Request) {
	s.render(w, 200, "power", page{Title: "Services and power", Data: map[string]any{
		"Units": RestartableUnits, "Recovery": readSmall(filepath.Join(s.opt.watchdogDir(), "recovery-mode"))}})
}

// ---- actions ----

type action struct {
	title     string
	warn      string
	params    []string
	noConfirm bool
	run       func(ctx context.Context, f url.Values) (string, error)
}

func (s *Server) actions() map[string]action {
	return map[string]action{
		"restart": {title: "Restart service", params: []string{"unit"}, warn: "The service restarts; console sessions may reconnect.",
			run: s.doRestart},
		"rollback": {title: "Roll back to the previous version", warn: "Runs csd-install --rollback: switches /usr/lib/csd/current back to previous, restores the pre-upgrade backup when it belongs to that version and restarts the stack.",
			run: s.doRollback},
		"restore": {title: "Restore backup", params: []string{"backup"}, warn: "Installer backup (tar.gz): stops csd-app and csd-broker, replaces /etc/csd and the database, then starts the stack. App backup (ZIP): csd-app restarts and replaces its configuration with the archive (secrets excluded). The current state is saved first as pre-restore-<time>.tar.gz.",
			run: func(ctx context.Context, f url.Values) (string, error) { return s.Restore(ctx, f.Get("backup")) }},
		"net-apply": {title: "Change network configuration", params: []string{"iface", "mode", "address", "gateway"},
			warn: "The change is applied immediately and reverted automatically after " + s.opt.RevertAfter.String() + " unless you confirm it from the new address.",
			run:  s.doNetApply},
		"net-confirm": {title: "Keep network change", noConfirm: true, run: func(context.Context, url.Values) (string, error) { return "network change kept", s.net.Confirm() }},
		"net-revert": {title: "Revert network change", noConfirm: true, run: func(ctx context.Context, _ url.Values) (string, error) {
			return "network change reverted", s.net.Revert(ctx, "reverted by operator")
		}},
		"clear-recovery": {title: "Leave recovery mode", warn: "Runs csd-escalate --clear (clears the recovery flag and escalation counters) and restarts csd-recovery on loopback only; start the stack afterwards if it is stopped.",
			run: s.doClear},
		"reboot":   {title: "Reboot", warn: "The host reboots; serial console sessions are interrupted.", run: s.power("reboot")},
		"shutdown": {title: "Shut down", warn: "The host powers off and must be started physically.", run: s.power("poweroff")},
	}
}

func (s *Server) hAction(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(s.csrf)) != 1 {
		http.Error(w, "forbidden: invalid CSRF token (reload the page)", http.StatusForbidden)
		return
	}
	name := r.PostForm.Get("action")
	a, ok := s.actions()[name]
	if !ok {
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	params := map[string]string{}
	for _, p := range a.params {
		params[p] = r.PostForm.Get(p)
	}
	if !a.noConfirm && r.PostForm.Get("confirm") != "yes" {
		keys := make([]string, 0, len(params))
		for k := range params {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		s.render(w, 200, "confirm", page{Title: "Confirm: " + a.title, Active: "-", Data: map[string]any{
			"Action": name, "Title": a.title, "Warn": a.warn, "Params": params, "Keys": keys}})
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	msg, err := a.run(ctx, r.PostForm)
	s.audit(name, params, msg, err)
	p := page{Title: a.title, Active: "-", Flash: msg}
	status := 200
	if err != nil {
		p.Flash, p.Error, status = "", err.Error(), 500
	}
	s.render(w, status, "result", p)
}

func (s *Server) doRestart(ctx context.Context, f url.Values) (string, error) {
	u := f.Get("unit")
	if !slices.Contains(RestartableUnits, u) {
		return "", fmt.Errorf("unit %q may not be restarted here", u)
	}
	out, err := s.opt.Runner.Run(ctx, "systemctl", "--no-block", "restart", u)
	if err != nil {
		return "", fmt.Errorf("systemctl restart %s: %w: %s", u, err, strings.TrimSpace(string(out)))
	}
	return "restart of " + u + " requested", nil
}

// detached starts cmd as a transient systemd unit, so it survives a restart of csd-recovery and
// runs outside this unit's sandbox (the installer writes /usr/local).
func (s *Server) detached(ctx context.Context, kind string, cmd ...string) (string, error) {
	unit := "csd-recovery-" + kind + "-" + s.opt.Now().UTC().Format("20060102t150405")
	args := append([]string{"--unit=" + unit, "--collect", "--quiet", "--"}, cmd...)
	out, err := s.opt.Runner.Run(ctx, "systemd-run", args...)
	if err != nil {
		return "", fmt.Errorf("systemd-run: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return unit + ".service", nil
}

func (s *Server) doRollback(ctx context.Context, _ url.Values) (string, error) {
	cur, prev := s.versions()
	if prev == "" {
		return "", fmt.Errorf("no previous version installed (current %q)", cur)
	}
	unit, err := s.detached(ctx, "rollback", s.opt.InstallCmd, "--rollback")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("rollback %s -> %s started as %s; follow it on the Logs page (it takes up to a few minutes)", cur, prev, unit), nil
}

func (s *Server) doClear(ctx context.Context, _ url.Values) (string, error) {
	s.opt.After(time.Second, func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if _, err := s.detached(ctx, "clear", s.opt.EscalateCmd, "--clear"); err != nil {
			s.log.Error("clear recovery mode", "err", err)
		}
	})
	return "recovery mode is being cleared; csd-recovery restarts in a moment and then listens on loopback only", nil
}

func (s *Server) power(verb string) func(context.Context, url.Values) (string, error) {
	return func(context.Context, url.Values) (string, error) {
		s.opt.After(time.Second, func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			if out, err := s.opt.Runner.Run(ctx, "systemctl", verb); err != nil {
				s.log.Error("power action", "verb", verb, "err", err, "out", string(out))
			}
		})
		return "systemctl " + verb + " in one second", nil
	}
}

func (s *Server) doNetApply(ctx context.Context, f url.Values) (string, error) {
	pc, err := s.net.Apply(ctx, NetRequest{Iface: f.Get("iface"), Mode: f.Get("mode"), Address: f.Get("address"), Gateway: f.Get("gateway")})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("applied %s on %s %s; confirm on the Network page before %s or it is reverted",
		pc.Req.Mode, pc.Req.Iface, pc.Req.Address, pc.Deadline.UTC().Format(time.RFC3339)), nil
}

// ---- audit ----

const maxAuditBytes = 1 << 20

// audit appends one JSON line to <state>/recovery/audit.log (rotated to audit.log.1 at 1 MiB).
func (s *Server) audit(action string, params map[string]string, result string, err error) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	rec := map[string]any{"ts": s.opt.Now().UTC().Format(time.RFC3339), "action": action, "params": params, "result": result}
	if err != nil {
		rec["error"] = err.Error()
	}
	s.log.Info("recovery action", "action", action, "params", params, "result", result, "err", err)
	dir := s.opt.recoveryDir()
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	p := filepath.Join(dir, "audit.log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > maxAuditBytes {
		_ = os.Rename(p, p+".1")
	}
	f, ferr := os.OpenFile(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if ferr != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(rec)
	f.Write(append(b, '\n'))
}
