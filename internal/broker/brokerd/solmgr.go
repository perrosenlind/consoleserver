package brokerd

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/api"
	"github.com/perrosenlind/consoleserver/internal/broker/session"
	"github.com/perrosenlind/consoleserver/internal/broker/sol"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// SOLListener is the state of one Serial-over-IP listener.
type SOLListener struct {
	Adapter    string `json:"adapter"`
	Protocol   string `json:"protocol"`
	Address    string `json:"address"`
	MaxClients int    `json:"max_clients,omitempty"`
	State      string `json:"state"` // listening | failed
	Error      string `json:"error,omitempty"`
	Clients    int    `json:"clients"`
}

// SOLReload is the POST /broker/v1/sol/reload response.
type SOLReload struct {
	Listeners []SOLListener `json:"listeners"`
	Started   []string      `json:"started"`   // addresses
	Stopped   []string      `json:"stopped"`   // addresses (removed, or rebound with a new spec)
	Unchanged []string      `json:"unchanged"` // addresses
	Failed    []string      `json:"failed"`    // addresses that could not be bound
}

type solRunning struct {
	spec   SOLSpec
	srv    *sol.Server
	cancel context.CancelFunc
	done   chan struct{}
	err    string // bind failure ("" = listening)
}

// solManager owns the Serial-over-IP listeners and reconciles them with
// the configured specs (config file + DB setting broker.serial_over_ip)
// without touching listeners whose spec did not change.
type solManager struct {
	mgr     *session.Manager
	db      *db.DB
	cfg     []SOLSpec
	lockTTL time.Duration
	log     *slog.Logger
	parent  context.Context

	recMu   sync.Mutex // serializes Reconcile
	mu      sync.Mutex
	running map[string]*solRunning // by address
}

func newSOLManager(parent context.Context, mgr *session.Manager, d *db.DB, cfg []SOLSpec, lockTTL time.Duration, log *slog.Logger) *solManager {
	return &solManager{mgr: mgr, db: d, cfg: cfg, lockTTL: lockTTL, log: log, parent: parent, running: map[string]*solRunning{}}
}

// specKey identifies everything that requires a rebind when changed.
func specKey(s SOLSpec) SOLSpec {
	s.Enabled = nil
	return s
}

// Reconcile starts, stops and rebinds listeners to match the current specs.
func (m *solManager) Reconcile(ctx context.Context) SOLReload {
	m.recMu.Lock()
	defer m.recMu.Unlock()
	want := map[string]SOLSpec{}
	for _, sp := range solSpecs(ctx, m.db, m.cfg, m.log) {
		want[sp.Address] = sp
	}
	res := SOLReload{Started: []string{}, Stopped: []string{}, Unchanged: []string{}, Failed: []string{}}

	m.mu.Lock()
	var stop []*solRunning
	for addr, r := range m.running {
		sp, ok := want[addr]
		if ok && specKey(sp) == specKey(r.spec) && r.err == "" {
			res.Unchanged = append(res.Unchanged, addr)
			delete(want, addr)
			continue
		}
		delete(m.running, addr)
		if r.err == "" {
			stop = append(stop, r)
			res.Stopped = append(res.Stopped, addr)
		}
	}
	m.mu.Unlock()
	// Stop before start: a rebind on the same address needs the port free.
	for _, r := range stop {
		r.cancel()
		<-r.done
		m.log.Info("serial-over-IP listener stopped", "adapter", r.spec.Adapter, "addr", r.spec.Address)
	}
	addrs := make([]string, 0, len(want))
	for a := range want {
		addrs = append(addrs, a)
	}
	sort.Strings(addrs)
	for _, a := range addrs {
		r := m.start(want[a])
		m.mu.Lock()
		m.running[a] = r
		m.mu.Unlock()
		if r.err != "" {
			res.Failed = append(res.Failed, a)
		} else {
			res.Started = append(res.Started, a)
		}
	}
	sort.Strings(res.Stopped)
	sort.Strings(res.Unchanged)
	res.Listeners = m.Status()
	return res
}

func (m *solManager) start(spec SOLSpec) *solRunning {
	r := &solRunning{spec: spec, done: make(chan struct{})}
	srv, err := sol.New(m.mgr, sol.Config{Protocol: sol.Protocol(spec.Protocol), Addr: spec.Address, MaxClients: spec.MaxClients,
		LockTTL: m.lockTTL, Logger: m.log,
		Session: func(ctx context.Context) (string, error) {
			sess, err := m.mgr.EnsureSerial(ctx, spec.Adapter)
			return sess.ID, err
		}})
	var ln net.Listener
	if err == nil {
		var lc net.ListenConfig
		ln, err = lc.Listen(m.parent, "tcp", spec.Address)
	}
	if err != nil {
		r.err = err.Error()
		close(r.done)
		m.log.Error("serial-over-IP listener not started", "adapter", spec.Adapter, "addr", spec.Address, "err", err)
		return r
	}
	ctx, cancel := context.WithCancel(m.parent)
	r.srv, r.cancel = srv, cancel
	go func() {
		defer close(r.done)
		if err := srv.Serve(ctx, ln); err != nil {
			m.log.Error("serial-over-IP listener failed", "adapter", spec.Adapter, "addr", spec.Address, "err", err)
		}
	}()
	m.log.Info("serial-over-IP listener", "adapter", spec.Adapter, "protocol", spec.Protocol, "addr", spec.Address)
	return r
}

// Status lists the listeners (sorted by address).
func (m *solManager) Status() []SOLListener {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SOLListener, 0, len(m.running))
	for _, r := range m.running {
		l := SOLListener{Adapter: r.spec.Adapter, Protocol: r.spec.Protocol, Address: r.spec.Address, MaxClients: r.spec.MaxClients, State: "listening"}
		if r.err != "" {
			l.State, l.Error = "failed", r.err
		} else {
			l.Clients = r.srv.Clients()
		}
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out
}

// Adapters returns the adapter targets of all configured listeners (they
// need a session without clients, §79).
func (m *solManager) Adapters() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.running))
	for _, r := range m.running {
		out = append(out, r.spec.Adapter)
	}
	sort.Strings(out)
	return out
}

// Count returns the number of listening listeners.
func (m *solManager) Count() int {
	n := 0
	for _, l := range m.Status() {
		if l.State == "listening" {
			n++
		}
	}
	return n
}

// StopAll stops every listener and waits for them.
func (m *solManager) StopAll() {
	m.recMu.Lock()
	defer m.recMu.Unlock()
	m.mu.Lock()
	rs := make([]*solRunning, 0, len(m.running))
	for a, r := range m.running {
		rs = append(rs, r)
		delete(m.running, a)
	}
	m.mu.Unlock()
	for _, r := range rs {
		if r.cancel != nil {
			r.cancel()
		}
		<-r.done
	}
}

// register mounts:
//
//	POST /broker/v1/sol/reload     -> SOLReload (re-read config + DB setting, reconcile)
//	GET  /broker/v1/sol/listeners  -> {"listeners":[SOLListener]}
func (m *solManager) register(mux *http.ServeMux) {
	mux.HandleFunc("POST /broker/v1/sol/reload", func(w http.ResponseWriter, r *http.Request) {
		api.WriteJSON(w, http.StatusOK, m.Reconcile(r.Context()))
	})
	mux.HandleFunc("GET /broker/v1/sol/listeners", func(w http.ResponseWriter, _ *http.Request) {
		api.WriteJSON(w, http.StatusOK, map[string]any{"listeners": m.Status()})
	})
}
