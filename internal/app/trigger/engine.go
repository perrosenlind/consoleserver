package trigger

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Config wires the engine. Only Clock-independent fields are optional; nil
// dependencies simply disable the related feature.
type Config struct {
	Broker   SessionBroker   // console streams; nil = syslog only
	Resolver SessionResolver // optional
	Syslog   SyslogSource    // optional
	Hosts    HostResolver    // optional
	Vendors  VendorPatternProvider
	Actions  []Action
	Store    Persister
	Clock    Clock
	Logger   *slog.Logger

	SyncInterval  time.Duration // session list resync (default 10s)
	MaxSessions   int           // concurrently watched sessions (default 64)
	MaxLine       int           // default 4096
	ActionQueue   int           // pending fires (default 64)
	ActionWorkers int           // default 2
	ActionTimeout time.Duration // per fire (default 30s)
	// NoDefaults skips installing DefaultTriggers when the store is empty.
	NoDefaults bool
}

type runtime struct {
	mu      sync.Mutex
	stats   Stats
	limiter *limiter
}

type compiled struct {
	t  Trigger
	m  *matcher
	rt *runtime
}

type triggerSet struct {
	console   []*compiled
	syslog    []*compiled
	maxWindow int
}

type job struct {
	fire    Fire
	actions []ActionSpec
	rt      *runtime
}

// Engine evaluates triggers over console streams and syslog.
type Engine struct {
	cfg     Config
	log     *slog.Logger
	actions map[string]Action

	mu       sync.Mutex
	triggers map[string]Trigger
	rts      map[string]*runtime
	set      atomic.Pointer[triggerSet]

	vmu     sync.Mutex
	vendors map[string]map[string][]*matcher // vendor -> category -> matchers

	wmu      sync.Mutex
	watchers map[string]*watcher

	jobs        chan job
	droppedJobs atomic.Uint64
	kick        chan struct{}
	runCtx      atomic.Pointer[context.Context]
}

// New creates an engine and loads persisted (or default) triggers.
func New(ctx context.Context, cfg Config) (*Engine, error) {
	if cfg.Clock == nil {
		cfg.Clock = RealClock{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.SyncInterval <= 0 {
		cfg.SyncInterval = 10 * time.Second
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 64
	}
	if cfg.ActionQueue <= 0 {
		cfg.ActionQueue = 64
	}
	if cfg.ActionWorkers <= 0 {
		cfg.ActionWorkers = 2
	}
	if cfg.ActionTimeout <= 0 {
		cfg.ActionTimeout = 30 * time.Second
	}
	e := &Engine{
		cfg: cfg, log: cfg.Logger.With("component", "trigger"),
		actions: map[string]Action{}, triggers: map[string]Trigger{}, rts: map[string]*runtime{},
		vendors: map[string]map[string][]*matcher{}, watchers: map[string]*watcher{},
		jobs: make(chan job, cfg.ActionQueue), kick: make(chan struct{}, 1),
	}
	for _, a := range cfg.Actions {
		e.actions[a.Type()] = a
	}
	var list []Trigger
	if cfg.Store != nil {
		var err error
		if list, err = cfg.Store.LoadTriggers(ctx); err != nil {
			return nil, fmt.Errorf("load triggers: %w", err)
		}
	}
	if len(list) == 0 && !cfg.NoDefaults {
		list = DefaultTriggers()
	}
	now := cfg.Clock.Now()
	for _, t := range list {
		if err := t.Validate(e.actions); err != nil {
			e.log.Warn("skipping invalid trigger", "id", t.ID, "err", err)
			continue
		}
		if t.CreatedAt.IsZero() {
			t.CreatedAt, t.UpdatedAt = now, now
		}
		e.triggers[t.ID] = t
	}
	e.rebuild()
	return e, nil
}

// ActionTypes lists available action types.
func (e *Engine) ActionTypes() []string {
	out := make([]string, 0, len(e.actions))
	for k := range e.actions {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "trg_" + hex.EncodeToString(b[:])
}

// rebuild recompiles the active set; caller holds e.mu or is constructing.
func (e *Engine) rebuild() {
	set := &triggerSet{}
	for id, t := range e.triggers {
		rt := e.rts[id]
		if rt == nil {
			rt = &runtime{limiter: newLimiter()}
			e.rts[id] = rt
		}
		if !t.Enabled {
			continue
		}
		m, err := compileCondition(t.Condition)
		if err != nil {
			continue
		}
		c := &compiled{t: t, m: m, rt: rt}
		if t.hasSource(SourceConsole) {
			set.console = append(set.console, c)
			if t.Condition.WindowLines > set.maxWindow {
				set.maxWindow = t.Condition.WindowLines
			}
		}
		if t.hasSource(SourceSyslog) {
			set.syslog = append(set.syslog, c)
		}
	}
	for id := range e.rts {
		if _, ok := e.triggers[id]; !ok {
			delete(e.rts, id)
		}
	}
	sort.Slice(set.console, func(i, j int) bool { return set.console[i].t.ID < set.console[j].t.ID })
	sort.Slice(set.syslog, func(i, j int) bool { return set.syslog[i].t.ID < set.syslog[j].t.ID })
	e.set.Store(set)
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

// --- CRUD ------------------------------------------------------------------

func invalid(err error) error { return contracts.Errf(contracts.ErrInvalid, err.Error()) }

// List returns all triggers with stats, sorted by name.
func (e *Engine) List() []TriggerView {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]TriggerView, 0, len(e.triggers))
	for id, t := range e.triggers {
		out = append(out, TriggerView{Trigger: t, Stats: e.statsLocked(id)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (e *Engine) statsLocked(id string) Stats {
	rt := e.rts[id]
	if rt == nil {
		return Stats{}
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.stats
}

// Get returns one trigger.
func (e *Engine) Get(id string) (TriggerView, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	t, ok := e.triggers[id]
	if !ok {
		return TriggerView{}, contracts.Errf(contracts.ErrNotFound, "trigger not found")
	}
	return TriggerView{Trigger: t, Stats: e.statsLocked(id)}, nil
}

// Create validates and stores a new trigger.
func (e *Engine) Create(ctx context.Context, t Trigger) (Trigger, error) {
	if err := t.Validate(e.actions); err != nil {
		return Trigger{}, invalid(err)
	}
	t.ID, t.Builtin = newID(), false
	t.CreatedAt = e.cfg.Clock.Now()
	t.UpdatedAt = t.CreatedAt
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.triggers) >= MaxTriggers {
		return Trigger{}, contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("at most %d triggers", MaxTriggers))
	}
	if e.cfg.Store != nil {
		if err := e.cfg.Store.SaveTrigger(ctx, t); err != nil {
			return Trigger{}, err
		}
	}
	e.triggers[t.ID] = t
	e.rebuild()
	return t, nil
}

// Update replaces a trigger definition (stats and limiter state are kept).
func (e *Engine) Update(ctx context.Context, id string, t Trigger) (Trigger, error) {
	if err := t.Validate(e.actions); err != nil {
		return Trigger{}, invalid(err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	old, ok := e.triggers[id]
	if !ok {
		return Trigger{}, contracts.Errf(contracts.ErrNotFound, "trigger not found")
	}
	t.ID, t.Builtin, t.CreatedAt, t.UpdatedAt = id, old.Builtin, old.CreatedAt, e.cfg.Clock.Now()
	if e.cfg.Store != nil {
		if err := e.cfg.Store.SaveTrigger(ctx, t); err != nil {
			return Trigger{}, err
		}
	}
	e.triggers[id] = t
	e.rebuild()
	return t, nil
}

// SetEnabled toggles a trigger without other changes.
func (e *Engine) SetEnabled(ctx context.Context, id string, on bool) (Trigger, error) {
	v, err := e.Get(id)
	if err != nil {
		return Trigger{}, err
	}
	v.Trigger.Enabled = on
	return e.Update(ctx, id, v.Trigger)
}

// Delete removes a trigger.
func (e *Engine) Delete(ctx context.Context, id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.triggers[id]; !ok {
		return contracts.Errf(contracts.ErrNotFound, "trigger not found")
	}
	if e.cfg.Store != nil {
		if err := e.cfg.Store.DeleteTrigger(ctx, id); err != nil {
			return err
		}
	}
	delete(e.triggers, id)
	e.rebuild()
	return nil
}

// TestResult is the dry-run outcome of evaluating text against a trigger.
type TestResult struct {
	Matched bool     `json:"matched"`
	Line    string   `json:"line,omitempty"`
	Match   string   `json:"match,omitempty"`
	Groups  []string `json:"groups,omitempty"`
}

// Test evaluates raw text (ANSI stripped, split into lines) against a
// trigger definition without firing actions or touching limiter state.
func (e *Engine) Test(t Trigger, text string) ([]TestResult, error) {
	if t.Name == "" {
		t.Name = "test"
	}
	if err := t.Validate(e.actions); err != nil {
		return nil, invalid(err)
	}
	m, _ := compileCondition(t.Condition)
	if len(text) > 256<<10 {
		return nil, contracts.Errf(contracts.ErrInvalid, "test text limited to 256 KiB")
	}
	var out []TestResult
	win := newWindow(t.Condition.WindowLines)
	la := NewLineAssembler(e.cfg.MaxLine)
	eval := func(line string) {
		win.push(line)
		var r TestResult
		if t.Condition.WindowLines > 1 {
			joined, start := win.joined(t.Condition.WindowLines)
			if mt, g, ok := m.lastMatch(joined, start); ok {
				r = TestResult{Matched: true, Line: joined, Match: mt, Groups: g}
			}
		} else if mt, g, _, ok := m.match(line); ok {
			r = TestResult{Matched: true, Line: line, Match: mt, Groups: g}
		}
		if r.Matched && len(out) < 100 {
			out = append(out, r)
		}
	}
	la.Feed([]byte(text), eval)
	if p := la.Partial(); p != "" {
		eval(p)
	}
	return out, nil
}

// --- runtime ---------------------------------------------------------------

// Run starts action workers, the session sync loop and the syslog consumer;
// it returns when ctx is done.
func (e *Engine) Run(ctx context.Context) error {
	e.runCtx.Store(&ctx)
	var wg sync.WaitGroup
	for i := 0; i < e.cfg.ActionWorkers; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); e.worker(ctx) }()
	}
	if e.cfg.Syslog != nil {
		wg.Add(1)
		go func() { defer wg.Done(); e.syslogLoop(ctx) }()
	}
	if e.cfg.Broker != nil {
		wg.Add(1)
		go func() { defer wg.Done(); e.syncLoop(ctx) }()
	}
	wg.Wait()
	e.wmu.Lock()
	for id, w := range e.watchers {
		w.cancel()
		delete(e.watchers, id)
	}
	e.wmu.Unlock()
	return nil
}

func (e *Engine) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-e.jobs:
			e.execute(ctx, j)
		}
	}
}

func (e *Engine) execute(ctx context.Context, j job) {
	ctx, cancel := context.WithTimeout(ctx, e.cfg.ActionTimeout)
	defer cancel()
	f := j.fire
	for _, spec := range j.actions {
		a, ok := e.actions[spec.Type]
		if !ok {
			continue
		}
		if err := a.Execute(ctx, &f, spec.Params); err != nil {
			j.rt.mu.Lock()
			j.rt.stats.ActionErrs++
			j.rt.mu.Unlock()
			e.log.Warn("trigger action failed", "trigger", f.Trigger.ID, "action", spec.Type, "err", err)
		}
	}
}

// DroppedFires counts fires dropped because the action queue was full.
func (e *Engine) DroppedFires() uint64 { return e.droppedJobs.Load() }

// fire applies limits and enqueues actions. Never blocks.
func (e *Engine) fire(c *compiled, key string, f Fire) {
	now := e.cfg.Clock.Now()
	c.rt.mu.Lock()
	c.rt.stats.Matches++
	if !c.rt.limiter.allow(c.t.Limits, key, now) {
		c.rt.stats.Suppressed++
		c.rt.mu.Unlock()
		return
	}
	c.rt.stats.Fired++
	c.rt.stats.LastFired = now
	c.rt.mu.Unlock()

	f.Trigger = c.t
	if f.TS.IsZero() {
		f.TS = now
	}
	f.Event = contracts.Event{
		TS: f.TS, Severity: c.t.Severity, Category: "trigger", Type: "trigger.fired",
		Message:   fmt.Sprintf("%s: %s", c.t.Name, truncate(f.Line, 512)),
		SessionID: f.Session.SessionID, AdapterID: f.Session.AdapterID, DeviceID: f.Session.DeviceID,
		Source: contracts.SourceTrigger,
		Data: map[string]any{"trigger_id": c.t.ID, "trigger_name": c.t.Name, "source": string(f.Source),
			"line": truncate(f.Line, 2048), "match": truncate(f.Match, 512)},
	}
	if len(f.Groups) > 0 {
		f.Event.Data["groups"] = f.Groups
	}
	if f.Syslog != nil {
		f.Event.Data["syslog_host"] = f.Syslog.Host
		f.Event.Data["syslog_app"] = f.Syslog.App
		f.Event.Data["syslog_severity"] = f.Syslog.Severity
	}
	if f.Seq != 0 {
		f.Event.Data["seq"] = f.Seq
	}
	if len(c.t.Actions) == 0 {
		return
	}
	select {
	case e.jobs <- job{fire: f, actions: c.t.Actions, rt: c.rt}:
	default:
		e.droppedJobs.Add(1)
		e.log.Warn("trigger action queue full; fire dropped", "trigger", c.t.ID)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// scopeMatch checks the trigger scope against session/host info.
func scopeMatch(sc Scope, info SessionInfo, syslogHost string, isSyslog bool) bool {
	if isSyslog {
		if len(sc.SyslogHosts) > 0 && !globAny(sc.SyslogHosts, syslogHost) {
			return false
		}
	} else {
		if len(sc.SessionIDs) > 0 && !globAny(sc.SessionIDs, info.SessionID) {
			return false
		}
		if len(sc.AdapterIDs) > 0 && !globAny(sc.AdapterIDs, info.AdapterID) {
			return false
		}
	}
	if len(sc.DeviceIDs) > 0 && !globAny(sc.DeviceIDs, info.DeviceID) {
		return false
	}
	if len(sc.Groups) > 0 && !globAnyOf(sc.Groups, info.Groups) {
		return false
	}
	if len(sc.Vendors) > 0 && !globAny(sc.Vendors, strings.ToLower(info.Vendor)) && !globAny(sc.Vendors, info.Vendor) {
		return false
	}
	return true
}

// vendorMatchers returns compiled vendor patterns for vendor/category.
func (e *Engine) vendorMatchers(vendor, category string) []*matcher {
	if e.cfg.Vendors == nil || vendor == "" || category == "" {
		return nil
	}
	e.vmu.Lock()
	defer e.vmu.Unlock()
	cats, ok := e.vendors[vendor]
	if !ok {
		if len(e.vendors) >= 64 {
			e.vendors = map[string]map[string][]*matcher{}
		}
		cats = map[string][]*matcher{}
		pats := e.cfg.Vendors.VendorPatterns(vendor)
		if len(pats) > 256 {
			pats = pats[:256]
		}
		for _, p := range pats {
			m, err := compileRegex(p.Regex, false)
			if err != nil {
				e.log.Warn("invalid vendor trigger pattern", "vendor", vendor, "name", p.Name, "err", err)
				continue
			}
			cats[p.Category] = append(cats[p.Category], m)
		}
		e.vendors[vendor] = cats
	}
	return cats[category]
}

// ReloadVendorPatterns clears the vendor pattern cache.
func (e *Engine) ReloadVendorPatterns() {
	e.vmu.Lock()
	e.vendors = map[string]map[string][]*matcher{}
	e.vmu.Unlock()
}

// evalLine evaluates one console line (win already contains it).
func (e *Engine) evalLine(info SessionInfo, line string, win *window, ts time.Time, seq uint64) {
	set := e.set.Load()
	for _, c := range set.console {
		if !scopeMatch(c.t.Scope, info, "", false) {
			continue
		}
		var mt string
		var groups []string
		ok := false
		text := line
		if n := c.t.Condition.WindowLines; n > 1 {
			joined, start := win.joined(n)
			text = joined
			mt, groups, ok = c.m.lastMatch(joined, start)
		} else {
			mt, groups, _, ok = c.m.match(line)
		}
		if !ok {
			for _, vm := range e.vendorMatchers(info.Vendor, c.t.Condition.VendorCategory) {
				if mt, groups, _, ok = vm.match(line); ok {
					text = line
					break
				}
			}
		}
		if ok {
			e.fire(c, "s:"+info.SessionID, Fire{Source: SourceConsole, TS: ts, Line: text, Match: mt, Groups: groups, Session: info, Seq: seq})
		}
	}
}

// EvalSyslog evaluates one syslog message (exported for syslog servers that
// push instead of implementing SyslogSource).
func (e *Engine) EvalSyslog(ctx context.Context, msg SyslogMessage) {
	set := e.set.Load()
	if len(set.syslog) == 0 {
		return
	}
	var info SessionInfo
	if e.cfg.Hosts != nil {
		info, _ = e.cfg.Hosts.ResolveHost(ctx, msg.Host)
	}
	info.SessionID, info.AdapterID = "", ""
	text := msg.Msg
	if text == "" {
		text = msg.Raw
	}
	text = StripANSI(truncate(text, 8192))
	for _, c := range set.syslog {
		if ms := c.t.Scope.MaxSyslogSeverity; ms != nil && msg.Severity > *ms {
			continue
		}
		if !scopeMatch(c.t.Scope, info, msg.Host, true) {
			continue
		}
		mt, groups, _, ok := c.m.match(text)
		if !ok {
			for _, vm := range e.vendorMatchers(info.Vendor, c.t.Condition.VendorCategory) {
				if mt, groups, _, ok = vm.match(text); ok {
					break
				}
			}
		}
		if ok {
			m := msg
			e.fire(c, "h:"+msg.Host, Fire{Source: SourceSyslog, TS: msg.TS, Line: text, Match: mt, Groups: groups, Session: info, Syslog: &m})
		}
	}
}

func (e *Engine) syslogLoop(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		ch, err := e.cfg.Syslog.Messages(ctx)
		if err == nil {
			backoff = time.Second
		recv:
			for {
				select {
				case <-ctx.Done():
					return
				case msg, ok := <-ch:
					if !ok {
						break recv
					}
					e.EvalSyslog(ctx, msg)
				}
			}
		} else {
			e.log.Warn("syslog source unavailable", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

// --- console watching --------------------------------------------------------

// window is a bounded ring of recent lines for multi-line conditions.
type window struct {
	lines []string
	size  int
	next  int
	n     int
}

func newWindow(size int) *window {
	if size < 1 {
		size = 1
	}
	return &window{lines: make([]string, size), size: size}
}

func (w *window) push(l string) {
	w.lines[w.next] = l
	w.next = (w.next + 1) % w.size
	if w.n < w.size {
		w.n++
	}
}

// joined returns the last n lines joined by "\n" and the byte offset at
// which the newest line starts.
func (w *window) joined(n int) (string, int) {
	if n > w.n {
		n = w.n
	}
	var b strings.Builder
	start := 0
	for i := n; i >= 1; i-- {
		l := w.lines[(w.next-i+w.size)%w.size]
		if i == 1 {
			start = b.Len()
		}
		b.WriteString(l)
		if i > 1 {
			b.WriteByte('\n')
		}
	}
	return b.String(), start
}

type watcher struct {
	cancel context.CancelFunc
	info   atomic.Pointer[SessionInfo]
	done   chan struct{}
}

func (e *Engine) syncLoop(ctx context.Context) {
	t := time.NewTicker(e.cfg.SyncInterval)
	defer t.Stop()
	for {
		e.Sync(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-e.kick:
		}
	}
}

// Sync attaches to active sessions (when console triggers exist) and
// detaches from closed ones. Called periodically by Run.
func (e *Engine) Sync(ctx context.Context) {
	if e.cfg.Broker == nil {
		return
	}
	want := map[string]contracts.Session{}
	if len(e.set.Load().console) > 0 {
		sessions, err := e.cfg.Broker.ListSessions(ctx)
		if err != nil {
			e.log.Warn("trigger: list sessions failed", "err", err)
			return
		}
		for _, s := range sessions {
			if s.State == contracts.SessionActive || s.State == contracts.SessionDegraded || s.State == contracts.SessionStarting {
				want[s.ID] = s
			}
		}
	}
	e.wmu.Lock()
	for id, w := range e.watchers {
		select {
		case <-w.done:
			delete(e.watchers, id) // stream ended; may be re-attached below
			continue
		default:
		}
		if _, ok := want[id]; !ok {
			w.cancel()
			delete(e.watchers, id)
		}
	}
	var toStart []contracts.Session
	for id, s := range want {
		if w, ok := e.watchers[id]; ok {
			info := e.resolve(ctx, s)
			w.info.Store(&info)
			continue
		}
		toStart = append(toStart, s)
	}
	e.wmu.Unlock()
	sort.Slice(toStart, func(i, j int) bool { return toStart[i].ID < toStart[j].ID })
	for _, s := range toStart {
		if err := e.watch(ctx, s); err != nil {
			e.log.Warn("trigger: attach failed", "session", s.ID, "err", err)
		}
	}
}

func (e *Engine) resolve(ctx context.Context, s contracts.Session) SessionInfo {
	if e.cfg.Resolver != nil {
		if info, err := e.cfg.Resolver.ResolveSession(ctx, s); err == nil {
			info.SessionID = s.ID
			return info
		}
	}
	info := SessionInfo{SessionID: s.ID}
	if s.Kind == contracts.KindSerial {
		info.AdapterID = s.Target
	}
	return info
}

// Watching returns the IDs of sessions currently watched.
func (e *Engine) Watching() []string {
	e.wmu.Lock()
	defer e.wmu.Unlock()
	out := make([]string, 0, len(e.watchers))
	for id := range e.watchers {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func (e *Engine) watch(ctx context.Context, s contracts.Session) error {
	e.wmu.Lock()
	if _, ok := e.watchers[s.ID]; ok {
		e.wmu.Unlock()
		return nil
	}
	if len(e.watchers) >= e.cfg.MaxSessions {
		e.wmu.Unlock()
		return contracts.Errf(contracts.ErrResourceLimit, "trigger engine session limit reached")
	}
	wctx, cancel := context.WithCancel(ctx)
	w := &watcher{cancel: cancel, done: make(chan struct{})}
	e.watchers[s.ID] = w
	e.wmu.Unlock()
	info := e.resolve(ctx, s)
	w.info.Store(&info)
	p := contracts.Principal{Name: "trigger-engine", Source: contracts.SourceTrigger, ClientID: "trigger:" + s.ID}
	sub, err := e.cfg.Broker.Attach(wctx, s.ID, p, 0, false)
	if err != nil {
		cancel()
		close(w.done)
		e.wmu.Lock()
		if e.watchers[s.ID] == w {
			delete(e.watchers, s.ID)
		}
		e.wmu.Unlock()
		return err
	}
	go e.consume(wctx, w, sub)
	return nil
}

func (e *Engine) consume(ctx context.Context, w *watcher, sub contracts.Subscription) {
	defer close(w.done)
	defer sub.Close()
	la := NewLineAssembler(e.cfg.MaxLine)
	win := newWindow(MaxWindowLines)
	var lastSeq uint64
	var lastTS int64
	emit := func(line string) {
		win.push(line)
		info := w.info.Load()
		e.evalLine(*info, line, win, time.Unix(0, lastTS).UTC(), lastSeq)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case f, ok := <-sub.Frames():
			if !ok {
				return
			}
			switch f.Dir {
			case contracts.DirRX:
				lastSeq, lastTS = f.Seq, f.TS
				if lastTS == 0 {
					lastTS = e.cfg.Clock.Now().UnixNano()
				}
				la.Feed(f.Data, emit)
			case contracts.DirEvent:
				if f.Event == nil {
					continue
				}
				switch f.Event.Type {
				case contracts.EvGap, contracts.EvDeviceGone:
					la.Reset() // never stitch a line across lost data
				case contracts.EvClosed:
					return
				}
			}
		}
	}
}

// ErrNoSession is returned by WatchSession when the broker is not set.
var ErrNoSession = errors.New("trigger: no broker configured")

// WatchSession attaches to a session immediately (instead of waiting for
// the next Sync).
func (e *Engine) WatchSession(ctx context.Context, s contracts.Session) error {
	if e.cfg.Broker == nil {
		return ErrNoSession
	}
	if rc := e.runCtx.Load(); rc != nil {
		ctx = *rc
	}
	return e.watch(ctx, s)
}
