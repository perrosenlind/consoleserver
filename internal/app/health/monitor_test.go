package health

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestRealClock(t *testing.T) {
	c := realClock{}
	if c.Now().Location() != time.UTC {
		t.Fatal("not UTC")
	}
	<-c.After(time.Millisecond)
	tk := c.NewTicker(time.Millisecond)
	<-tk.C()
	tk.Stop()
}

func TestAdapters(t *testing.T) {
	a := AgentHealthFunc(func(context.Context) (AgentSnapshot, error) { return AgentSnapshot{CPUPercent: 1}, nil })
	if s, _ := a.SystemHealth(context.Background()); s.CPUPercent != 1 {
		t.Fatal(s)
	}
	f := ServiceHealthFunc(func(context.Context) []contracts.Health { return []contracts.Health{{Component: "app"}} })
	if len(f.ServiceHealth(context.Background())) != 1 {
		t.Fatal("services")
	}
}

func TestNewDefaultsAndInvalid(t *testing.T) {
	m, err := New(Options{})
	if err != nil || m.o.PollInterval != 15*time.Second || m.o.SeriesLength != 1440 || m.o.MaxTracked != 256 ||
		m.o.EventsWait != 25*time.Second || m.o.SeriesResolution != time.Minute || m.o.MinTriggerGap != 2*time.Second {
		t.Fatalf("%+v %v", m.o, err)
	}
	bad := DefaultThresholds()
	bad.Sustain = 0
	if _, err := New(Options{Thresholds: &bad}); err == nil {
		t.Fatal("invalid thresholds accepted")
	}
	// No sources at all: poll is a no-op.
	m.Poll(context.Background())
	if len(m.Conditions(true)) != 0 {
		t.Fatal("conditions without sources")
	}
}

func TestLevelHigh(t *testing.T) {
	cases := []struct {
		cur  int
		v    float64
		want int
	}{
		{levelOK, 60, levelOK},
		{levelOK, 70, levelWarning},
		{levelOK, 80, levelCritical},
		{levelCritical, 78, levelCritical}, // within hysteresis
		{levelCritical, 77, levelWarning},
		{levelWarning, 68, levelWarning},
		{levelWarning, 67, levelOK},
		{levelNotice, 68, levelOK},
	}
	for _, c := range cases {
		if got := levelHigh(c.cur, c.v, 70, 80, 3); got != c.want {
			t.Errorf("levelHigh(%d, %v) = %d want %d", c.cur, c.v, got, c.want)
		}
	}
}

func TestTemperatureHysteresisAndSustain(t *testing.T) {
	h := newHarness(t, nil)
	setT := func(c float64) {
		h.agent.set(func(s *AgentSnapshot) { s.Temps = []Temp{{Zone: "z0", Celsius: c}, {Zone: "z1", Celsius: 30}} })
	}
	h.poll(0)
	if c, _ := h.cond(CondTemperature); c.Active || c.Value != 50 {
		t.Fatalf("%+v", c)
	}
	setT(72)
	h.poll(time.Second)
	if c, _ := h.cond(CondTemperature); c.Active {
		t.Fatal("raised without sustain")
	}
	h.poll(time.Second)
	c, _ := h.cond(CondTemperature)
	if !c.Active || c.Severity != "warning" || c.Threshold != 70 || !strings.Contains(c.Message, "72.0") {
		t.Fatalf("%+v", c)
	}
	setT(81)
	h.poll(time.Second)
	h.poll(time.Second)
	if c, _ := h.cond(CondTemperature); c.Severity != "critical" || c.Threshold != 80 {
		t.Fatalf("%+v", c)
	}
	setT(78) // within hysteresis of crit
	h.poll(time.Second)
	h.poll(time.Second)
	if c, _ := h.cond(CondTemperature); c.Severity != "critical" {
		t.Fatalf("%+v", c)
	}
	setT(60)
	h.poll(time.Second)
	setT(81) // interrupted: sustain counter restarts
	h.poll(time.Second)
	setT(60)
	h.poll(time.Second)
	h.poll(time.Second)
	if c, _ := h.cond(CondTemperature); c.Active || c.Severity != "info" {
		t.Fatalf("%+v", c)
	}
	want := []string{"health.temperature:warning", "health.temperature:critical", "health.temperature.cleared:info"}
	var got []string
	for _, x := range h.pub.types() {
		if strings.HasPrefix(x, "health.temperature") {
			got = append(got, x)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("events %v", got)
	}
	ev := h.pub.evs[len(h.pub.evs)-1]
	if ev.Category != EventCategory || ev.Source != contracts.SourceSystem || ev.Data["previous"] != "critical" || ev.Data["level"] != "info" {
		t.Fatalf("%+v", ev)
	}
}

func TestMemoryDiskCPU(t *testing.T) {
	h := newHarness(t, func(_ *Options, th *Thresholds) { th.Sustain = 1 })
	h.agent.set(func(s *AgentSnapshot) {
		s.MemAvailBytes = 40 * mib
		s.Storage = []Storage{{Path: "/", UsedPct: 50}, {Path: "/var/lib/csd", UsedPct: 96}}
		s.CPUPercent = 99
	})
	h.poll(0)
	if c, _ := h.cond(CondMemory); c.Severity != "critical" || c.Value != 40 || c.Threshold != 48 {
		t.Fatalf("mem %+v", c)
	}
	if c, _ := h.cond(CondDisk); c.Severity != "critical" || c.Data["path"] != "/var/lib/csd" {
		t.Fatalf("disk %+v", c)
	}
	if c, _ := h.cond(CondCPU); c.Severity != "warning" {
		t.Fatalf("cpu %+v", c)
	}
	h.agent.set(func(s *AgentSnapshot) { s.MemAvailBytes = 90 * mib; s.CPUPercent = 90 })
	h.poll(time.Second)
	if c, _ := h.cond(CondMemory); c.Severity != "warning" {
		t.Fatalf("mem %+v", c)
	}
	if c, _ := h.cond(CondCPU); !c.Active {
		t.Fatal("cpu cleared within hysteresis")
	}
	h.agent.set(func(s *AgentSnapshot) {
		s.MemAvailBytes = 200 * mib
		s.CPUPercent = 10
		s.MemTotalBytes = 0
		s.Storage = nil
		s.Temps = nil
	})
	h.poll(time.Second)
	if c, _ := h.cond(CondCPU); c.Active {
		t.Fatal("cpu not cleared")
	}
	if c, _ := h.cond(CondMemory); !c.Active {
		t.Fatal("memory without total should keep state")
	}
}

func TestCPUDisabled(t *testing.T) {
	h := newHarness(t, func(_ *Options, th *Thresholds) { th.CPUWarnPct = 0 })
	h.poll(0)
	if _, ok := h.cond(CondCPU); ok {
		t.Fatal("cpu condition tracked while disabled")
	}
}

func TestPowerFlags(t *testing.T) {
	h := newHarness(t, nil)
	h.agent.set(func(s *AgentSnapshot) {
		s.Throttle = &Throttle{UnderVoltage: true, UnderVoltageOccurred: true, Raw: 0x10001}
	})
	h.poll(0)
	if c, _ := h.cond(CondUndervoltage); c.Severity != "critical" || c.Data["raw"] != uint32(0x10001) {
		t.Fatalf("immediate (no sustain) critical expected: %+v", c)
	}
	h.agent.set(func(s *AgentSnapshot) {
		s.Throttle = &Throttle{UnderVoltageOccurred: true, Throttled: true, FreqCapped: true}
	})
	h.poll(time.Second)
	if c, _ := h.cond(CondUndervoltage); c.Severity != "warning" || !strings.Contains(c.Message, "occurred") {
		t.Fatalf("%+v", c)
	}
	if c, _ := h.cond(CondThrottling); c.Severity != "warning" || !strings.Contains(c.Message, "throttled, frequency capped") {
		t.Fatalf("%+v", c)
	}
	h.agent.set(func(s *AgentSnapshot) {
		s.Throttle = &Throttle{ThrottledOccurred: true, SoftTempLimitOccurred: true, FreqCappedOccurred: true}
	})
	h.poll(time.Second)
	if c, _ := h.cond(CondThrottling); c.Severity != "notice" || !strings.Contains(c.Message, "soft temperature limit") {
		t.Fatalf("%+v", c)
	}
	if c, _ := h.cond(CondUndervoltage); c.Active {
		t.Fatalf("%+v", c)
	}

	h2 := newHarness(t, func(_ *Options, th *Thresholds) {
		th.Undervoltage, th.UndervoltageOccurred, th.Throttling = false, false, false
	})
	h2.agent.set(func(s *AgentSnapshot) { s.Throttle = &Throttle{UnderVoltage: true, Throttled: true} })
	h2.poll(0)
	if _, ok := h2.cond(CondUndervoltage); ok {
		t.Fatal("disabled undervoltage tracked")
	}
	if _, ok := h2.cond(CondThrottling); ok {
		t.Fatal("disabled throttling tracked")
	}
	h3 := newHarness(t, func(_ *Options, th *Thresholds) { th.UndervoltageOccurred = false })
	h3.agent.set(func(s *AgentSnapshot) { s.Throttle = &Throttle{UnderVoltageOccurred: true} })
	h3.poll(0)
	if c, _ := h3.cond(CondUndervoltage); c.Active {
		t.Fatal("occurred bit alerted while disabled")
	}
}

func TestAgentUnreachable(t *testing.T) {
	h := newHarness(t, nil)
	h.agent.set(func(s *AgentSnapshot) { s.Temps = []Temp{{Celsius: 90}} })
	h.poll(0)
	h.poll(time.Second)
	h.agent.mu.Lock()
	h.agent.err = errors.New("dial tcp 192.0.2.1:8443: refused")
	h.agent.mu.Unlock()
	for range 2 {
		h.poll(time.Second)
	}
	if c, _ := h.cond(CondAgentUnreachable); c.Active {
		t.Fatal("raised too early")
	}
	h.poll(time.Second)
	c, _ := h.cond(CondAgentUnreachable)
	if c.Severity != "critical" || !strings.Contains(c.Message, "refused") || c.Value != 3 {
		t.Fatalf("%+v", c)
	}
	if c, _ := h.cond(CondTemperature); c.Severity != "critical" {
		t.Fatal("snapshot conditions must keep state while the agent is unreachable")
	}
	if d := h.m.Dashboard(0); d.AgentError == "" || d.Agent == nil {
		t.Fatalf("%+v", d)
	}
	h.agent.mu.Lock()
	h.agent.err = nil
	h.agent.mu.Unlock()
	h.poll(time.Second)
	if c, _ := h.cond(CondAgentUnreachable); c.Active {
		t.Fatal("not cleared")
	}
}

func TestUSBInstability(t *testing.T) {
	h := newHarness(t, func(o *Options, _ *Thresholds) { o.MaxTracked = 3 })
	h.m.HandleHostEvent(contracts.HostEvent{Type: "usb.unstable", Data: map[string]any{"path": "1-1.4", "count": 4}})
	h.m.HandleHostEvent(contracts.HostEvent{Type: "usb.unstable", Key: "1-1.2"})
	h.m.HandleHostEvent(contracts.HostEvent{Type: "usb.unstable"}) // no path: ignored
	h.m.HandleHostEvent(contracts.HostEvent{Type: "adapter.removed"})
	h.m.HandleHostEvent(contracts.HostEvent{Type: "network.up"})
	h.usb.topo = contracts.USBNode{Kind: "root", Children: []contracts.USBNode{
		{Kind: "hub", Path: "1-1", Children: []contracts.USBNode{
			{Kind: "device", Path: "1-1.3", AdapterKey: "usb-serial:0403:6001:FT000001", Unstable: true},
			{Kind: "device", Path: "1-1.4", AdapterKey: "usb-serial:0403:6001:FT000002"},
		}},
	}}
	h.poll(0)
	c, _ := h.cond(CondUSBUnstable)
	if c.Severity != "warning" || !slices.Equal(c.Data["paths"].([]string), []string{"1-1.2", "1-1.3", "1-1.4"}) {
		t.Fatalf("%+v", c)
	}
	d := h.m.Dashboard(0)
	if d.USB.Devices != 2 || d.USB.Hubs != 1 || d.USB.Adapters != 2 || len(d.USB.Unstable) != 3 {
		t.Fatalf("%+v", d.USB)
	}
	h.m.HandleHostEvent(contracts.HostEvent{Type: "usb.stable", Data: map[string]any{"path": "1-1.4"}})
	h.m.HandleHostEvent(contracts.HostEvent{Type: "usb.stable", Data: map[string]any{"path": "1-1.2"}})
	h.usb.topo = contracts.USBNode{Kind: "root"}
	h.poll(time.Second)
	if c, _ := h.cond(CondUSBUnstable); c.Active {
		t.Fatalf("%+v", c)
	}
	// Adapter flapping: 3 events within the window.
	key := "usb-serial:0403:6001:FT000001"
	for range 5 {
		h.m.HandleHostEvent(contracts.HostEvent{Type: "adapter.removed", Key: key, TS: h.clk.Now()})
	}
	if l := len(h.m.flaps[key]); l != 6 && l != 5 {
		// bounded to 2*AdapterFlapCount
		t.Fatalf("flap history %d", l)
	}
	h.poll(time.Second)
	c, _ = h.cond(CondUSBUnstable)
	if !c.Active || !slices.Equal(c.Data["adapters"].([]string), []string{key}) {
		t.Fatalf("%+v", c)
	}
	h.usb.err = errors.New("agent down")
	h.poll(11 * time.Minute) // window elapsed
	if c, _ := h.cond(CondUSBUnstable); c.Active {
		t.Fatal("flapping not pruned")
	}
	if d := h.m.Dashboard(0); d.USB.Error == "" {
		t.Fatal("usb error not reported")
	}
	// MaxTracked bounds the maps.
	for _, p := range []string{"a", "b", "c", "d", "e"} {
		h.m.HandleHostEvent(contracts.HostEvent{Type: "usb.unstable", Key: p})
		h.m.HandleHostEvent(contracts.HostEvent{Type: "adapter.reconnected", Key: p})
	}
	if len(h.m.unstable) > 3 || len(h.m.flaps) > 3 {
		t.Fatalf("unbounded: %d %d", len(h.m.unstable), len(h.m.flaps))
	}
	h4 := newHarness(t, func(_ *Options, th *Thresholds) { th.USBInstability = false })
	h4.poll(0)
	if _, ok := h4.cond(CondUSBUnstable); ok {
		t.Fatal("disabled usb tracked")
	}
}

func TestServices(t *testing.T) {
	h := newHarness(t, nil)
	h.setServices(
		contracts.Health{Component: "broker", Status: "ok"},
		contracts.Health{Component: "app", Status: "degraded", Checks: map[string]string{"db": "slow"}},
		contracts.Health{Component: "agent", Status: "failing"},
		contracts.Health{Component: "", Status: "failing"},
	)
	h.poll(0)
	if c, _ := h.cond("service.broker"); c.Active {
		t.Fatal("ok service active")
	}
	if c, _ := h.cond("service.app"); c.Severity != "warning" || c.Data["checks"] == nil {
		t.Fatalf("%+v", c)
	}
	if c, _ := h.cond("service.agent"); c.Severity != "critical" {
		t.Fatalf("%+v", c)
	}
	conds := h.m.Conditions(false)
	if len(conds) != 2 || conds[0].Name != "service.agent" {
		t.Fatalf("sort: %+v", conds)
	}
	if !slices.Contains(h.pub.types(), "health.service.agent:critical") {
		t.Fatal(h.pub.types())
	}
	d := h.m.Dashboard(0)
	if len(d.Services) != 4 {
		t.Fatal(d.Services)
	}
}

func TestNotifications(t *testing.T) {
	h := newHarness(t, func(_ *Options, th *Thresholds) {
		th.Sustain = 1
		th.NotifyTargets = []string{"ntg_1", "ntg_2"}
		th.NotifyMaxPerHour = 4
	})
	h.not.err = errors.New("queue full") // logged only
	hot := func(c float64) { h.agent.set(func(s *AgentSnapshot) { s.Temps = []Temp{{Celsius: c}} }) }
	hot(72)
	h.poll(0) // warning -> notified (2 targets)
	hot(85)
	h.poll(time.Minute) // escalation -> notified despite interval
	hot(40)
	h.poll(time.Minute) // clear of notified episode -> notified
	hot(72)
	h.poll(time.Minute) // re-raise within 15m -> suppressed
	want := []string{
		"ntg_1/health.temperature", "ntg_2/health.temperature",
		"ntg_1/health.temperature", "ntg_2/health.temperature",
		"ntg_1/health.temperature.cleared", "ntg_2/health.temperature.cleared",
	}
	if got := h.not.types(); !slices.Equal(got, want) {
		t.Fatalf("notes %v", got)
	}
	if h.m.Suppressed() != 1 {
		t.Fatalf("suppressed %d", h.m.Suppressed())
	}
	hot(40)
	h.poll(time.Minute) // clear of a non-notified episode: nothing
	hot(72)
	h.poll(20 * time.Minute) // interval elapsed but global cap 4/h reached (3 sends so far +1 = 4)
	hot(40)
	h.poll(time.Minute)
	hot(72)
	h.poll(20 * time.Minute)
	if h.m.Suppressed() < 2 {
		t.Fatalf("global cap not applied: %d %v", h.m.Suppressed(), h.not.types())
	}
	// notice-level conditions are below the default min severity
	h.not.notes = nil
	h.agent.set(func(s *AgentSnapshot) { s.Throttle = &Throttle{ThrottledOccurred: true} })
	h.poll(2 * time.Hour)
	for _, n := range h.not.types() {
		if strings.Contains(n, "throttling") {
			t.Fatal("notice notified")
		}
	}
	// published event id is passed to the notifier
	if len(h.not.notes) > 0 && h.not.notes[0].ev.ID == "" {
		t.Fatal("event id not propagated")
	}
}

func TestNoNotifyWithoutTargets(t *testing.T) {
	h := newHarness(t, func(o *Options, th *Thresholds) { th.NotifyTargets = nil; th.Sustain = 1 })
	h.agent.set(func(s *AgentSnapshot) { s.Temps = []Temp{{Celsius: 90}} })
	h.poll(0)
	if len(h.not.types()) != 0 {
		t.Fatal("notified without targets")
	}
	h2 := newHarness(t, func(o *Options, th *Thresholds) { o.Notifier = nil; th.Sustain = 1 })
	h2.agent.set(func(s *AgentSnapshot) { s.Temps = []Temp{{Celsius: 90}} })
	h2.poll(0)
	h2.pub.err = errors.New("store full")
	h2.agent.set(func(s *AgentSnapshot) { s.Temps = []Temp{{Celsius: 20}} })
	h2.poll(time.Second) // publish error is logged
}

func TestSeries(t *testing.T) {
	s := newSeries(time.Minute, 3)
	base := time.Date(2026, 3, 4, 10, 0, 0, 0, time.UTC)
	snap := func(cpu float64, avail uint64, temp float64, disk float64) AgentSnapshot {
		return AgentSnapshot{CPUPercent: cpu, MemTotalBytes: 1000 * mib, MemAvailBytes: avail * mib,
			Temps: []Temp{{Celsius: temp}}, Storage: []Storage{{Path: "/", UsedPct: disk}}}
	}
	s.add(base, snap(10, 500, 40, 30))
	s.add(base.Add(20*time.Second), snap(30, 400, 45, 31))
	pts := s.points(time.Time{})
	if len(pts) != 1 || pts[0].CPUPct != 20 || pts[0].MemAvailMiB != 400 || pts[0].MemUsedPct != 60 ||
		*pts[0].TempC != 45 || pts[0].DiskUsedPct != 31 || pts[0].Samples != 2 {
		t.Fatalf("%+v", pts)
	}
	for i := 1; i <= 4; i++ {
		s.add(base.Add(time.Duration(i)*time.Minute), snap(float64(i), 100, 50, 10))
	}
	pts = s.points(time.Time{})
	if len(pts) != 4 || !pts[0].TS.Equal(base.Add(time.Minute)) || !pts[3].TS.Equal(base.Add(4*time.Minute)) {
		t.Fatalf("ring: %+v", pts)
	}
	if pts := s.points(base.Add(3 * time.Minute)); len(pts) != 2 {
		t.Fatalf("since: %+v", pts)
	}
	e := newSeries(time.Minute, 2)
	e.add(base, AgentSnapshot{CPUPercent: 5})
	if p := e.points(time.Time{}); p[0].MemAvailMiB != 0 || p[0].TempC != nil {
		t.Fatalf("%+v", p)
	}
	if round2(-1.234) != -1.23 {
		t.Fatal(round2(-1.234))
	}
}

func TestDashboard(t *testing.T) {
	h := newHarness(t, func(o *Options, _ *Thresholds) { o.Agent = h0Agent(); o.USB = nil })
	h.agent = h.m.o.Agent.(*fakeAgent)
	h.poll(0)
	h.poll(time.Minute)
	h.poll(time.Minute)
	d := h.m.Dashboard(60 * time.Second)
	if d.Agent == nil || d.AgentAt == nil || len(d.Series.Points) != 2 || d.Series.Resolution != contracts.Duration(time.Minute) ||
		d.Thresholds.TempWarnC != 70 || d.USB.Unstable == nil || d.USB.Flapping == nil || d.Conditions == nil {
		t.Fatalf("%+v", d)
	}
	if d := h.m.Dashboard(0); len(d.Series.Points) != 3 {
		t.Fatalf("%d", len(d.Series.Points))
	}
}

func h0Agent() *fakeAgent { return &fakeAgent{snap: healthySnap()} }

func TestThresholdPersistence(t *testing.T) {
	st := &fakeStore{m: map[string][]byte{}}
	h := newHarness(t, func(o *Options, _ *Thresholds) { o.Store = st })
	ctx := context.Background()
	if err := h.m.Load(ctx); err != nil {
		t.Fatal(err)
	}
	th, err := h.m.MergeThresholds(ctx, []byte(`{"temp_warn_c":65,"notify_targets":null}`))
	if err != nil || th.TempWarnC != 65 || th.TempCritC != 80 || th.NotifyTargets == nil {
		t.Fatalf("%+v %v", th, err)
	}
	h2 := newHarness(t, func(o *Options, _ *Thresholds) { o.Store = st })
	if err := h2.m.Load(ctx); err != nil || h2.m.Thresholds().TempWarnC != 65 {
		t.Fatalf("load: %v %+v", err, h2.m.Thresholds())
	}
	if _, err := h.m.MergeThresholds(ctx, []byte(`{`)); err == nil {
		t.Fatal("bad JSON accepted")
	}
	if _, err := h.m.MergeThresholds(ctx, []byte(`{"temp_crit_c":10}`)); err == nil {
		t.Fatal("invalid accepted")
	}
	st.setErr = errors.New("db")
	if _, err := h.m.SetThresholds(ctx, DefaultThresholds()); err == nil {
		t.Fatal("store error ignored")
	}
	st.m[StoreKey] = []byte(`{"sustain":0}`)
	if err := h2.m.Load(ctx); err == nil {
		t.Fatal("invalid stored thresholds accepted")
	}
	st.getErr = errors.New("db")
	if err := h2.m.Load(ctx); err == nil {
		t.Fatal("get error ignored")
	}
	var nostore Monitor
	if err := nostore.Load(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestValidate(t *testing.T) {
	if err := DefaultThresholds().Validate(); err != nil {
		t.Fatal(err)
	}
	mods := map[string]func(*Thresholds){
		"pct":       func(t *Thresholds) { t.DiskCritPct = 101 },
		"temp":      func(t *Thresholds) { t.TempCritC = 60 },
		"mem":       func(t *Thresholds) { t.MemAvailCritMiB = 200 },
		"disk":      func(t *Thresholds) { t.DiskWarnPct = 0 },
		"hyst":      func(t *Thresholds) { t.TempHystC = -1 },
		"sustain":   func(t *Thresholds) { t.Sustain = 61 },
		"flapcount": func(t *Thresholds) { t.AdapterFlapCount = 0 },
		"flapwin":   func(t *Thresholds) { t.AdapterFlapWindow = contracts.Duration(time.Second) },
		"agent":     func(t *Thresholds) { t.AgentFailures = 0 },
		"targets":   func(t *Thresholds) { t.NotifyTargets = make([]string, 17) },
		"interval":  func(t *Thresholds) { t.NotifyInterval = contracts.Duration(-1) },
		"perhour":   func(t *Thresholds) { t.NotifyMaxPerHour = 0 },
		"severity":  func(t *Thresholds) { t.NotifyMinSeverity = "info" },
		"unknown":   func(t *Thresholds) { t.NotifyMinSeverity = "loud" },
		"targetid":  func(t *Thresholds) { t.NotifyTargets = []string{""} },
	}
	for name, mod := range mods {
		th := DefaultThresholds()
		mod(&th)
		if err := th.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// fakeEventsSource serves scripted responses.
type fakeEventsSource struct {
	ch    chan []contracts.HostEvent
	errs  chan error
	since chan uint64
}

func (f *fakeEventsSource) Events(ctx context.Context, since uint64, _ time.Duration) ([]contracts.HostEvent, error) {
	select {
	case f.since <- since:
	default:
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case err := <-f.errs:
		return nil, err
	case evs := <-f.ch:
		return evs, nil
	}
}

func TestRunEventsAndTriggers(t *testing.T) {
	src := &fakeEventsSource{ch: make(chan []contracts.HostEvent), errs: make(chan error), since: make(chan uint64, 16)}
	st := &fakeStore{m: map[string][]byte{}, getErr: errors.New("db")} // load error is logged
	h := newHarness(t, func(o *Options, _ *Thresholds) { o.AgentEvents = src; o.Store = st })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- h.m.Run(ctx) }()
	waitUntil(t, "first poll", func() bool { return h.agent.count() >= 1 })

	src.ch <- []contracts.HostEvent{{Seq: 7, Type: "health.undervoltage"}, {Seq: 5, Type: "usb.unstable", Key: "1-1.4"}}
	// Right after the first poll the trigger is deferred by MinTriggerGap.
	waitUntil(t, "deferred trigger", func() bool { return h.clk.waiting() > 0 })
	h.m.Trigger() // coalesced into the deferred poll
	time.Sleep(5 * time.Millisecond)
	if h.agent.count() != 1 {
		t.Fatal("trigger not throttled")
	}
	h.clk.Advance(2 * time.Second)
	waitUntil(t, "triggered poll", func() bool { return h.agent.count() >= 2 })
	h.clk.Advance(3 * time.Second)
	h.m.Trigger() // gap elapsed: immediate
	waitUntil(t, "immediate poll", func() bool { return h.agent.count() >= 3 })
	if s := <-src.since; s != 0 {
		t.Fatalf("since %d", s)
	}
	// empty response: idle wait of 1s on the fake clock
	src.ch <- nil
	waitUntil(t, "idle wait", func() bool { return h.clk.waiting() > 0 })
	h.clk.Advance(time.Second)
	waitUntil(t, "resumed with since=7", func() bool {
		select {
		case s := <-src.since:
			return s == 7
		default:
			return false
		}
	})
	src.errs <- errors.New("agent restarting")
	waitUntil(t, "backoff", func() bool { return h.clk.waiting() > 0 })
	h.clk.Advance(time.Second)
	src.errs <- errors.New("again")
	waitUntil(t, "backoff 2", func() bool { return h.clk.waiting() > 0 })
	h.clk.Advance(2 * time.Second)

	n := h.agent.count()
	h.clk.Tick()
	waitUntil(t, "ticker poll", func() bool { return h.agent.count() > n })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRunEventsCancelDuringBackoff(t *testing.T) {
	src := &fakeEventsSource{ch: make(chan []contracts.HostEvent), errs: make(chan error), since: make(chan uint64, 16)}
	h := newHarness(t, func(o *Options, _ *Thresholds) { o.AgentEvents = src })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.m.runEvents(ctx); close(done) }()
	src.errs <- errors.New("x")
	waitUntil(t, "backoff", func() bool { return h.clk.waiting() > 0 })
	cancel()
	<-done

	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() { h.m.runEvents(ctx2); close(done2) }()
	src.ch <- nil
	waitUntil(t, "idle", func() bool { return h.clk.waiting() > 1 })
	cancel2()
	<-done2
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout: %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestThresholdChangeTriggers(t *testing.T) {
	h := newHarness(t, nil)
	if _, err := h.m.SetThresholds(context.Background(), DefaultThresholds()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-h.m.trigger:
	default:
		t.Fatal("no trigger")
	}
	h.m.Trigger()
	h.m.Trigger() // coalesced, never blocks
}
