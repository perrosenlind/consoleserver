package health

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Options configures the Monitor. All sources are optional.
type Options struct {
	Agent       AgentHealthSource
	AgentEvents AgentEventsSource
	USB         USBSource
	Services    ServiceHealthSource
	Events      EventPublisher
	Notifier    Notifier
	Store       ThresholdStore // persists thresholds under StoreKey
	Thresholds  *Thresholds    // initial thresholds (default DefaultThresholds)
	Logger      *slog.Logger
	Clock       Clock

	PollInterval     time.Duration // default 15s
	EventsWait       time.Duration // long-poll hint (default 25s)
	SeriesResolution time.Duration // default 1m
	SeriesLength     int           // buckets kept (default 1440 = 24h at 1m)
	MaxTracked       int           // max unstable paths / flapping adapters / services tracked (default 256)
	MinTriggerGap    time.Duration // min time between event-triggered polls (default 2s)
}

// StoreKey is the ThresholdStore key.
const StoreKey = "health.thresholds"

func (o *Options) defaults() {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Clock == nil {
		o.Clock = realClock{}
	}
	if o.PollInterval <= 0 {
		o.PollInterval = 15 * time.Second
	}
	if o.EventsWait <= 0 {
		o.EventsWait = 25 * time.Second
	}
	if o.SeriesResolution <= 0 {
		o.SeriesResolution = time.Minute
	}
	if o.SeriesLength <= 0 {
		o.SeriesLength = 1440
	}
	if o.MaxTracked <= 0 {
		o.MaxTracked = 256
	}
	if o.MinTriggerGap <= 0 {
		o.MinTriggerGap = 2 * time.Second
	}
}

// Condition names.
const (
	CondTemperature      = "temperature"
	CondMemory           = "memory"
	CondDisk             = "disk"
	CondCPU              = "cpu"
	CondUndervoltage     = "undervoltage"
	CondThrottling       = "throttling"
	CondUSBUnstable      = "usb_unstable"
	CondAgentUnreachable = "agent_unreachable"
	servicePrefix        = "service."
)

// Event category and type prefix of transition events. Raised and changed
// conditions use "health.<condition>", cleared ones "health.<condition>.cleared".
const (
	EventCategory = "health"
	eventPrefix   = "health."
)

// Levels.
const (
	levelOK = iota
	levelNotice
	levelWarning
	levelCritical
)

var levelSeverity = [...]string{"info", "notice", "warning", "critical"}

// Condition is the state of one health condition.
type Condition struct {
	Name      string         `json:"name"`
	Active    bool           `json:"active"`
	Severity  string         `json:"severity"`
	Since     time.Time      `json:"since"` // last transition
	Message   string         `json:"message"`
	Value     float64        `json:"value,omitempty"`
	Threshold float64        `json:"threshold,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
}

// obs is one evaluated observation of a condition.
type obs struct {
	name      string
	level     int
	msg       string
	value     float64
	threshold float64
	data      map[string]any
	sustained bool // subject to Thresholds.Sustain
}

type tracker struct {
	level    int
	pending  int // desired level awaiting sustain
	count    int
	notified bool // the active episode was notified
	lastNote time.Time
	cond     Condition
}

type transition struct {
	cond      Condition
	prev, cur int
	notified  bool // previous state was notified
}

// Monitor derives health conditions.
type Monitor struct {
	o       Options
	trigger chan struct{}

	mu         sync.Mutex
	th         Thresholds
	snap       *AgentSnapshot
	snapAt     time.Time
	lastPoll   time.Time
	agentErr   string
	failures   int
	topo       *contracts.USBNode
	topoErr    string
	services   []contracts.Health
	series     *series
	conds      map[string]*tracker
	unstable   map[string]time.Time   // usb path -> since (from events)
	flaps      map[string][]time.Time // adapter key -> removal/reconnect times
	notifySent []time.Time            // global rate window
	suppressed uint64
}

// New returns a Monitor.
func New(o Options) (*Monitor, error) {
	o.defaults()
	th := DefaultThresholds()
	if o.Thresholds != nil {
		th = o.Thresholds.clone()
	}
	if err := th.Validate(); err != nil {
		return nil, err
	}
	return &Monitor{
		o: o, th: th, trigger: make(chan struct{}, 1),
		series: newSeries(o.SeriesResolution, o.SeriesLength),
		conds:  map[string]*tracker{}, unstable: map[string]time.Time{}, flaps: map[string][]time.Time{},
	}, nil
}

// Load reads persisted thresholds from the store (missing key = keep current).
func (m *Monitor) Load(ctx context.Context) error {
	if m.o.Store == nil {
		return nil
	}
	m.mu.Lock()
	th := m.th.clone()
	m.mu.Unlock()
	err := m.o.Store.Get(ctx, StoreKey, &th)
	var ce *contracts.Error
	if errors.As(err, &ce) && ce.Code == contracts.ErrNotFound {
		return nil
	}
	if err != nil {
		return err
	}
	if err := th.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	m.th = th
	m.mu.Unlock()
	return nil
}

// Thresholds returns the current thresholds.
func (m *Monitor) Thresholds() Thresholds {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.th.clone()
}

// SetThresholds validates, persists and activates th.
func (m *Monitor) SetThresholds(ctx context.Context, th Thresholds) (Thresholds, error) {
	if th.NotifyTargets == nil {
		th.NotifyTargets = []string{}
	}
	if err := th.Validate(); err != nil {
		return Thresholds{}, err
	}
	if m.o.Store != nil {
		if err := m.o.Store.Set(ctx, StoreKey, th); err != nil {
			return Thresholds{}, err
		}
	}
	m.mu.Lock()
	m.th = th.clone()
	m.mu.Unlock()
	m.Trigger()
	return th, nil
}

// MergeThresholds applies a partial JSON document onto the current thresholds.
func (m *Monitor) MergeThresholds(ctx context.Context, patch []byte) (Thresholds, error) {
	th := m.Thresholds()
	if err := json.Unmarshal(patch, &th); err != nil {
		return Thresholds{}, contracts.Errf(contracts.ErrInvalid, "invalid JSON: "+err.Error())
	}
	return m.SetThresholds(ctx, th)
}

// Trigger requests an immediate poll (non-blocking, coalesced).
func (m *Monitor) Trigger() {
	select {
	case m.trigger <- struct{}{}:
	default:
	}
}

// Suppressed returns how many notifications were rate limited.
func (m *Monitor) Suppressed() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.suppressed
}

// Run loads thresholds, consumes agent events and polls every PollInterval
// (or on Trigger) until ctx ends.
func (m *Monitor) Run(ctx context.Context) error {
	if err := m.Load(ctx); err != nil {
		m.o.Logger.Warn("health: load thresholds", "err", err)
	}
	var wg sync.WaitGroup
	if m.o.AgentEvents != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.runEvents(ctx)
		}()
	}
	defer wg.Wait()
	m.Poll(ctx)
	t := m.o.Clock.NewTicker(m.o.PollInterval)
	defer t.Stop()
	var deferred <-chan time.Time // pending trigger held back by MinTriggerGap
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C():
			m.Poll(ctx)
		case <-m.trigger:
			if deferred != nil {
				continue
			}
			m.mu.Lock()
			wait := m.o.MinTriggerGap - m.o.Clock.Now().Sub(m.lastPoll)
			m.mu.Unlock()
			if wait > 0 {
				deferred = m.o.Clock.After(wait)
				continue
			}
			m.Poll(ctx)
		case <-deferred:
			deferred = nil
			m.Poll(ctx)
		}
	}
}

func (m *Monitor) sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-m.o.Clock.After(d):
		return true
	}
}

func (m *Monitor) runEvents(ctx context.Context) {
	var since uint64
	backoff := time.Second
	for ctx.Err() == nil {
		evs, err := m.o.AgentEvents.Events(ctx, since, m.o.EventsWait)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			m.o.Logger.Warn("health: agent events", "err", err)
			if !m.sleep(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		backoff = time.Second
		for _, ev := range evs {
			since = max(since, ev.Seq)
			m.HandleHostEvent(ev)
		}
		if len(evs) == 0 && !m.sleep(ctx, time.Second) {
			return
		}
	}
}

// HandleHostEvent consumes one agent HostEvent.
func (m *Monitor) HandleHostEvent(ev contracts.HostEvent) {
	ts := ev.TS
	if ts.IsZero() {
		ts = m.o.Clock.Now()
	}
	switch {
	case ev.Type == "usb.unstable" || ev.Type == "usb.stable":
		path, _ := ev.Data["path"].(string)
		if path == "" {
			path = ev.Key
		}
		if path == "" {
			return
		}
		m.mu.Lock()
		if ev.Type == "usb.stable" {
			delete(m.unstable, path)
		} else if _, ok := m.unstable[path]; ok || len(m.unstable) < m.o.MaxTracked {
			if !ok {
				m.unstable[path] = ts
			}
		}
		m.mu.Unlock()
	case ev.Type == "adapter.removed" || ev.Type == "adapter.reconnected":
		if ev.Key == "" {
			return
		}
		m.mu.Lock()
		l, ok := m.flaps[ev.Key]
		if ok || len(m.flaps) < m.o.MaxTracked {
			l = append(l, ts)
			if keep := 2 * m.th.AdapterFlapCount; len(l) > keep {
				l = append(l[:0], l[len(l)-keep:]...)
			}
			m.flaps[ev.Key] = l
		}
		m.mu.Unlock()
	case strings.HasPrefix(ev.Type, "health."):
		// fall through to the trigger below
	default:
		return
	}
	m.Trigger()
}

// Poll samples all sources once, updates conditions and dispatches
// transitions.
func (m *Monitor) Poll(ctx context.Context) {
	now := m.o.Clock.Now()
	var (
		snap     AgentSnapshot
		snapErr  error
		topo     contracts.USBNode
		topoErr  error
		services []contracts.Health
	)
	if m.o.Agent != nil {
		snap, snapErr = m.o.Agent.SystemHealth(ctx)
	}
	if m.o.USB != nil {
		topo, topoErr = m.o.USB.USBTopology(ctx)
	}
	if m.o.Services != nil {
		services = m.o.Services.ServiceHealth(ctx)
		if len(services) > m.o.MaxTracked {
			services = services[:m.o.MaxTracked]
		}
	}

	m.mu.Lock()
	m.lastPoll = now
	if m.o.Agent != nil {
		if snapErr != nil {
			m.failures++
			m.agentErr = snapErr.Error()
		} else {
			m.failures, m.agentErr = 0, ""
			s := snap
			m.snap, m.snapAt = &s, now
			m.series.add(now, snap)
		}
	}
	if m.o.USB != nil {
		if topoErr != nil {
			m.topoErr = topoErr.Error()
		} else {
			t := topo
			m.topo, m.topoErr = &t, ""
		}
	}
	if m.o.Services != nil {
		m.services = append([]contracts.Health(nil), services...)
	}
	var fresh *AgentSnapshot
	if snapErr == nil && m.o.Agent != nil {
		fresh = &snap
	}
	trs := m.applyLocked(now, m.evaluateLocked(now, fresh))
	m.mu.Unlock()
	m.dispatch(ctx, now, trs)
}

// evaluateLocked derives observations. snap is nil when no fresh agent
// sample exists: snapshot-based conditions then keep their state.
func (m *Monitor) evaluateLocked(now time.Time, snap *AgentSnapshot) []obs {
	th := m.th
	var out []obs
	cur := func(name string) int {
		if t := m.conds[name]; t != nil {
			return t.level
		}
		return levelOK
	}
	if snap != nil {
		if t, ok := maxTemp(*snap); ok {
			lv := levelHigh(cur(CondTemperature), t, th.TempWarnC, th.TempCritC, th.TempHystC)
			thr := th.TempWarnC
			if lv == levelCritical {
				thr = th.TempCritC
			}
			out = append(out, obs{name: CondTemperature, level: lv, value: round2(t), threshold: thr, sustained: true,
				msg: "SoC temperature " + fmtF(t) + " °C"})
		}
		if snap.MemTotalBytes > 0 {
			avail := float64(snap.MemAvailBytes) / mib
			lv := levelHigh(cur(CondMemory), -avail, -th.MemAvailWarnMiB, -th.MemAvailCritMiB, th.MemHystMiB)
			thr := th.MemAvailWarnMiB
			if lv == levelCritical {
				thr = th.MemAvailCritMiB
			}
			out = append(out, obs{name: CondMemory, level: lv, value: round2(avail), threshold: thr, sustained: true,
				msg: "available memory " + fmtF(avail) + " MiB"})
		}
		if d, path, ok := maxDisk(*snap); ok {
			lv := levelHigh(cur(CondDisk), d, th.DiskWarnPct, th.DiskCritPct, th.DiskHystPct)
			thr := th.DiskWarnPct
			if lv == levelCritical {
				thr = th.DiskCritPct
			}
			out = append(out, obs{name: CondDisk, level: lv, value: round2(d), threshold: thr, sustained: true,
				msg: "storage " + path + " " + fmtF(d) + " % used", data: map[string]any{"path": path}})
		}
		if th.CPUWarnPct > 0 {
			lv := levelHigh(cur(CondCPU), snap.CPUPercent, th.CPUWarnPct, 1000, th.CPUHystPct)
			out = append(out, obs{name: CondCPU, level: lv, value: round2(snap.CPUPercent), threshold: th.CPUWarnPct,
				sustained: true, msg: "CPU " + fmtF(snap.CPUPercent) + " % busy"})
		}
		if tr := snap.Throttle; tr != nil {
			if th.Undervoltage || th.UndervoltageOccurred {
				o := obs{name: CondUndervoltage, msg: "no undervoltage", data: map[string]any{"raw": tr.Raw}}
				switch {
				case tr.UnderVoltage && th.Undervoltage:
					o.level, o.msg = levelCritical, "undervoltage detected now: check the power supply"
				case tr.UnderVoltageOccurred && th.UndervoltageOccurred:
					o.level, o.msg = levelWarning, "undervoltage has occurred since boot"
				}
				out = append(out, o)
			}
			if th.Throttling {
				o := obs{name: CondThrottling, msg: "no throttling", data: map[string]any{"raw": tr.Raw}}
				switch {
				case tr.Throttled || tr.FreqCapped || tr.SoftTempLimit:
					o.level, o.msg = levelWarning, "CPU throttled now ("+throttleFlags(tr, false)+")"
				case tr.ThrottledOccurred || tr.FreqCappedOccurred || tr.SoftTempLimitOccurred:
					o.level, o.msg = levelNotice, "throttling has occurred since boot ("+throttleFlags(tr, true)+")"
				}
				out = append(out, o)
			}
		}
	}
	if m.o.Agent != nil {
		o := obs{name: CondAgentUnreachable, msg: "host agent reachable", value: float64(m.failures)}
		if m.failures >= th.AgentFailures {
			o.level, o.msg = levelCritical, "host agent unreachable: "+m.agentErr
		}
		out = append(out, o)
	}
	if th.USBInstability && (m.o.USB != nil || m.o.AgentEvents != nil) {
		paths, adapters := m.usbUnstableLocked(now)
		o := obs{name: CondUSBUnstable, msg: "USB stable"}
		if len(paths)+len(adapters) > 0 {
			o.level = levelWarning
			o.msg = "unstable USB: " + strings.Join(append(append([]string{}, paths...), adapters...), ", ")
			o.data = map[string]any{"paths": paths, "adapters": adapters}
			o.value = float64(len(paths) + len(adapters))
		}
		out = append(out, o)
	}
	for _, h := range m.services {
		if h.Component == "" {
			continue
		}
		o := obs{name: servicePrefix + h.Component, msg: h.Component + " " + h.Status, data: map[string]any{"status": h.Status}}
		switch h.Status {
		case "ok":
		case "failing":
			o.level = levelCritical
		default:
			o.level = levelWarning
		}
		if len(h.Checks) > 0 {
			o.data["checks"] = h.Checks
		}
		out = append(out, o)
	}
	return out
}

func throttleFlags(t *Throttle, occurred bool) string {
	var f []string
	add := func(on bool, name string) {
		if on {
			f = append(f, name)
		}
	}
	if occurred {
		add(t.ThrottledOccurred, "throttled")
		add(t.FreqCappedOccurred, "frequency capped")
		add(t.SoftTempLimitOccurred, "soft temperature limit")
	} else {
		add(t.Throttled, "throttled")
		add(t.FreqCapped, "frequency capped")
		add(t.SoftTempLimit, "soft temperature limit")
	}
	return strings.Join(f, ", ")
}

// usbUnstableLocked returns unstable USB paths (events + topology) and
// flapping adapters, pruning stale flap records.
func (m *Monitor) usbUnstableLocked(now time.Time) (paths, adapters []string) {
	set := map[string]bool{}
	for p := range m.unstable {
		set[p] = true
	}
	if m.topo != nil {
		walkUnstable(*m.topo, set, m.o.MaxTracked)
	}
	for p := range set {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	cutoff := now.Add(-time.Duration(m.th.AdapterFlapWindow))
	for k, l := range m.flaps {
		i := 0
		for i < len(l) && l[i].Before(cutoff) {
			i++
		}
		l = l[i:]
		if len(l) == 0 {
			delete(m.flaps, k)
			continue
		}
		m.flaps[k] = l
		if len(l) >= m.th.AdapterFlapCount {
			adapters = append(adapters, k)
		}
	}
	sort.Strings(adapters)
	return paths, adapters
}

func walkUnstable(n contracts.USBNode, set map[string]bool, limit int) {
	if n.Unstable && n.Path != "" && len(set) < limit {
		set[n.Path] = true
	}
	for _, c := range n.Children {
		walkUnstable(c, set, limit)
	}
}

// levelHigh maps a "higher is worse" value to a level with hysteresis:
// a level is entered at its threshold and left only below threshold-hyst.
func levelHigh(cur int, v, warn, crit, hyst float64) int {
	switch {
	case v >= crit:
		return levelCritical
	case cur == levelCritical && v > crit-hyst:
		return levelCritical
	case v >= warn:
		return levelWarning
	case cur >= levelWarning && v > warn-hyst:
		return levelWarning
	}
	return levelOK
}

// applyLocked updates trackers and returns transitions.
func (m *Monitor) applyLocked(now time.Time, list []obs) []transition {
	var out []transition
	for _, o := range list {
		t := m.conds[o.name]
		if t == nil {
			t = &tracker{cond: Condition{Name: o.name, Severity: levelSeverity[levelOK], Since: now}}
			m.conds[o.name] = t
		}
		t.cond.Message, t.cond.Value, t.cond.Threshold, t.cond.Data = o.msg, o.value, o.threshold, o.data
		if o.level == t.level {
			t.count = 0
			continue
		}
		if o.sustained && m.th.Sustain > 1 {
			if t.pending != o.level {
				t.pending, t.count = o.level, 0
			}
			t.count++
			if t.count < m.th.Sustain {
				continue
			}
		}
		prev := t.level
		t.level, t.count = o.level, 0
		t.cond.Active = o.level > levelOK
		t.cond.Severity = levelSeverity[o.level]
		t.cond.Since = now
		out = append(out, transition{cond: cloneCond(t.cond), prev: prev, cur: o.level, notified: t.notified})
	}
	return out
}

func cloneCond(c Condition) Condition {
	if c.Data != nil {
		d := make(map[string]any, len(c.Data))
		for k, v := range c.Data {
			d[k] = v
		}
		c.Data = d
	}
	return c
}

// dispatch publishes transition events and sends notifications.
func (m *Monitor) dispatch(ctx context.Context, now time.Time, trs []transition) {
	for _, tr := range trs {
		c := tr.cond
		typ := eventPrefix + c.Name
		sev := c.Severity
		if tr.cur == levelOK {
			typ += ".cleared"
			sev = "info"
		}
		data := map[string]any{
			"condition": c.Name, "active": c.Active, "level": levelSeverity[tr.cur],
			"previous": levelSeverity[tr.prev], "value": c.Value, "threshold": c.Threshold,
		}
		for k, v := range c.Data {
			if _, exists := data[k]; !exists {
				data[k] = v
			}
		}
		ev := contracts.Event{TS: now, Severity: sev, Category: EventCategory, Type: typ, Message: c.Message,
			Source: contracts.SourceSystem, Data: data}
		if m.o.Events != nil {
			if pub, err := m.o.Events.Publish(ctx, ev); err != nil {
				m.o.Logger.Warn("health: publish", "type", typ, "err", err)
			} else {
				ev = pub
			}
		}
		m.o.Logger.Info("health transition", "condition", c.Name, "level", levelSeverity[tr.cur], "previous", levelSeverity[tr.prev])
		m.notify(ctx, now, tr, ev)
	}
}

// notify routes a transition to the configured targets subject to rate
// limits: per condition at most once per NotifyInterval (escalations and the
// clear of a notified episode bypass it), and NotifyMaxPerHour globally.
func (m *Monitor) notify(ctx context.Context, now time.Time, tr transition, ev contracts.Event) {
	if m.o.Notifier == nil {
		return
	}
	m.mu.Lock()
	th := m.th
	t := m.conds[tr.cond.Name]
	if len(th.NotifyTargets) == 0 || t == nil {
		m.mu.Unlock()
		return
	}
	var send bool
	switch {
	case tr.cur == levelOK:
		send = tr.notified
	case severityRank[levelSeverity[tr.cur]] >= severityRank[th.NotifyMinSeverity]:
		escalation := tr.cur > tr.prev && tr.prev > levelOK
		send = escalation || t.lastNote.IsZero() || now.Sub(t.lastNote) >= time.Duration(th.NotifyInterval)
		if !send {
			m.suppressed++
		}
	}
	if send {
		cutoff := now.Add(-time.Hour)
		i := 0
		for i < len(m.notifySent) && !m.notifySent[i].After(cutoff) {
			i++
		}
		m.notifySent = append(m.notifySent[:0], m.notifySent[i:]...)
		if len(m.notifySent) >= th.NotifyMaxPerHour {
			send = false
			m.suppressed++
		} else {
			m.notifySent = append(m.notifySent, now)
		}
	}
	if send {
		if tr.cur == levelOK {
			t.notified = false
		} else {
			t.notified, t.lastNote = true, now
		}
	}
	targets := append([]string(nil), th.NotifyTargets...)
	m.mu.Unlock()
	if !send {
		return
	}
	for _, id := range targets {
		if err := m.o.Notifier.Notify(ctx, id, ev); err != nil {
			m.o.Logger.Warn("health: notify", "target", id, "err", err)
		}
	}
}

// Conditions returns the active conditions (all tracked ones when all is
// set), sorted by severity then name.
func (m *Monitor) Conditions(all bool) []Condition {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Condition{}
	for _, t := range m.conds {
		if all || t.cond.Active {
			out = append(out, cloneCond(t.cond))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := severityRank[out[i].Severity], severityRank[out[j].Severity]
		if ri != rj {
			return ri > rj
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// USBSummary summarises the USB topology for the dashboard.
type USBSummary struct {
	Devices  int      `json:"devices"`
	Hubs     int      `json:"hubs"`
	Adapters int      `json:"adapters"`
	Unstable []string `json:"unstable"`
	Flapping []string `json:"flapping"`
	Error    string   `json:"error,omitempty"`
}

func countUSB(n contracts.USBNode, s *USBSummary) {
	switch n.Kind {
	case "hub":
		s.Hubs++
	case "device":
		s.Devices++
	}
	if n.AdapterKey != "" {
		s.Adapters++
	}
	for _, c := range n.Children {
		countUSB(c, s)
	}
}

// Dashboard is the GET /health/dashboard response.
type Dashboard struct {
	TS         time.Time          `json:"ts"`
	Agent      *AgentSnapshot     `json:"agent,omitempty"`
	AgentAt    *time.Time         `json:"agent_at,omitempty"`
	AgentError string             `json:"agent_error,omitempty"`
	USB        USBSummary         `json:"usb"`
	Services   []contracts.Health `json:"services"`
	Conditions []Condition        `json:"conditions"`
	Series     Series             `json:"series"`
	Thresholds Thresholds         `json:"thresholds"`
}

// Dashboard returns the current snapshot, active conditions and the series
// of the last window (0 = everything kept).
func (m *Monitor) Dashboard(window time.Duration) Dashboard {
	conds := m.Conditions(false)
	now := m.o.Clock.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	d := Dashboard{TS: now, AgentError: m.agentErr, Conditions: conds, Thresholds: m.th.clone(),
		Services: append([]contracts.Health{}, m.services...)}
	if m.snap != nil {
		s := *m.snap
		at := m.snapAt
		d.Agent, d.AgentAt = &s, &at
	}
	if m.topo != nil {
		countUSB(*m.topo, &d.USB)
	}
	d.USB.Error = m.topoErr
	d.USB.Unstable, d.USB.Flapping = m.usbUnstableLocked(now)
	if d.USB.Unstable == nil {
		d.USB.Unstable = []string{}
	}
	if d.USB.Flapping == nil {
		d.USB.Flapping = []string{}
	}
	var since time.Time
	if window > 0 {
		since = now.Add(-window).Truncate(m.o.SeriesResolution)
	}
	d.Series = Series{Resolution: contracts.Duration(m.o.SeriesResolution), Points: m.series.points(since)}
	return d
}

func fmtF(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) }
