// Package health collects host health for the agent (§76): CPU, RAM,
// temperature, storage, Raspberry Pi power/throttling flags and network
// interfaces, and emits health.* HostEvents on condition transitions.
//
// Event types: "health.<condition>" when a condition becomes active and
// "health.<condition>.cleared" when it clears. Conditions: undervoltage,
// freq_capped, throttled, soft_temp_limit, temperature_high, memory_low,
// storage_low.
package health

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Throttle is the decoded Raspberry Pi get_throttled bitmask.
type Throttle struct {
	Raw                   uint32 `json:"raw"`
	UnderVoltage          bool   `json:"under_voltage"`
	FreqCapped            bool   `json:"freq_capped"`
	Throttled             bool   `json:"throttled"`
	SoftTempLimit         bool   `json:"soft_temp_limit"`
	UnderVoltageOccurred  bool   `json:"under_voltage_occurred"`
	FreqCappedOccurred    bool   `json:"freq_capped_occurred"`
	ThrottledOccurred     bool   `json:"throttled_occurred"`
	SoftTempLimitOccurred bool   `json:"soft_temp_limit_occurred"`
	// Source says where the flags came from: "sysfs" (firmware get_throttled
	// file), "vcgencmd" or "hwmon" (rpi_volt driver).
	Source string `json:"source,omitempty"`
	// Partial is true when the source reports only under-voltage; the other
	// flags are then unknown (false), not "clear".
	Partial bool `json:"partial,omitempty"`
}

// DecodeThrottled decodes the firmware bitmask: bits 0-3 are current
// conditions, bits 16-19 the "has occurred since boot" counterparts.
func DecodeThrottled(v uint32) Throttle {
	return Throttle{
		Raw:                   v,
		UnderVoltage:          v&(1<<0) != 0,
		FreqCapped:            v&(1<<1) != 0,
		Throttled:             v&(1<<2) != 0,
		SoftTempLimit:         v&(1<<3) != 0,
		UnderVoltageOccurred:  v&(1<<16) != 0,
		FreqCappedOccurred:    v&(1<<17) != 0,
		ThrottledOccurred:     v&(1<<18) != 0,
		SoftTempLimitOccurred: v&(1<<19) != 0,
	}
}

// ParseThrottled parses "throttled=0x50005" (vcgencmd), "0x50005" or the
// sysfs form "50005" (hex without prefix).
func ParseThrottled(s string) (uint32, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "throttled=")
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if s == "" {
		return 0, fmt.Errorf("health: empty throttled value")
	}
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return 0, fmt.Errorf("health: parse throttled %q: %w", s, err)
	}
	return uint32(v), nil
}

// Temp is one thermal zone reading.
type Temp struct {
	Zone    string  `json:"zone"`
	Type    string  `json:"type,omitempty"`
	Celsius float64 `json:"celsius"`
}

// Storage is filesystem usage of one path.
type Storage struct {
	Path       string  `json:"path"`
	TotalBytes uint64  `json:"total_bytes"`
	FreeBytes  uint64  `json:"free_bytes"` // available to unprivileged users
	UsedPct    float64 `json:"used_pct"`
	Error      string  `json:"error,omitempty"`
}

// NetIf summarises one network interface.
type NetIf struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac,omitempty"`
	Up        bool     `json:"up"`
	OperState string   `json:"oper_state,omitempty"`
	SpeedMbps int      `json:"speed_mbps,omitempty"`
	Addrs     []string `json:"addrs,omitempty"`
	MTU       int      `json:"mtu"`
}

// Snapshot is one health sample.
type Snapshot struct {
	TS            time.Time       `json:"ts"`
	CPUPercent    float64         `json:"cpu_percent"`
	MemTotalBytes uint64          `json:"mem_total_bytes"`
	MemAvailBytes uint64          `json:"mem_available_bytes"`
	Temps         []Temp          `json:"temps,omitempty"`
	Storage       []Storage       `json:"storage,omitempty"`
	Throttle      *Throttle       `json:"throttle,omitempty"`
	Net           []NetIf         `json:"net,omitempty"`
	Conditions    map[string]bool `json:"conditions"`
	CollectErrors []string        `json:"collect_errors,omitempty"`
}

// Collector gathers Snapshots. Roots are configurable for tests.
type Collector struct {
	ProcRoot     string   // default "/proc"
	SysRoot      string   // default "/sys"
	StoragePaths []string // default ["/"]
	// Vcgencmd runs `vcgencmd get_throttled`; nil uses exec when vcgencmd is
	// in PATH. Only consulted if the sysfs get_throttled file is absent.
	Vcgencmd func() (string, error)
	// Interfaces lists network interfaces (default net.Interfaces).
	Interfaces func() ([]net.Interface, error)
	Emit       func(typ, key string, data map[string]any)
	Logger     *slog.Logger

	TempHighC      float64 // default 80
	MemLowPct      float64 // available below this % => memory_low (default 5)
	StorageHighPct float64 // used above this % => storage_low (default 90)

	mu      sync.Mutex
	prevCPU []uint64
	uvSeen  bool // under-voltage observed via hwmon since the agent started
	latest  Snapshot
	conds   map[string]bool
}

func (c *Collector) proc(p ...string) string {
	r := c.ProcRoot
	if r == "" {
		r = "/proc"
	}
	return filepath.Join(append([]string{r}, p...)...)
}

func (c *Collector) sys(p ...string) string {
	r := c.SysRoot
	if r == "" {
		r = "/sys"
	}
	return filepath.Join(append([]string{r}, p...)...)
}

// readCPU returns the aggregate "cpu" line counters from /proc/stat.
func readCPU(path string) ([]uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 5 || fs[0] != "cpu" {
			continue
		}
		out := make([]uint64, 0, len(fs)-1)
		for _, x := range fs[1:] {
			v, err := strconv.ParseUint(x, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("health: bad /proc/stat field %q", x)
			}
			out = append(out, v)
		}
		return out, nil
	}
	return nil, fmt.Errorf("health: no cpu line in %s", path)
}

// cpuPercent computes busy% between two samples (idle = idle + iowait).
func cpuPercent(prev, cur []uint64) float64 {
	if len(prev) < 4 || len(cur) < 4 {
		return 0
	}
	var total, idle uint64
	for i := range cur {
		if i < len(prev) && cur[i] >= prev[i] {
			d := cur[i] - prev[i]
			total += d
			if i == 3 || i == 4 { // idle, iowait
				idle += d
			}
		}
	}
	if total == 0 {
		return 0
	}
	return float64(total-idle) * 100 / float64(total)
}

// readMeminfo returns MemTotal and MemAvailable in bytes.
func readMeminfo(path string) (total, avail uint64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	var free, buffers, cached uint64
	haveAvail := false
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 2 {
			continue
		}
		v, err := strconv.ParseUint(fs[1], 10, 64)
		if err != nil {
			continue
		}
		v *= 1024
		switch fs[0] {
		case "MemTotal:":
			total = v
		case "MemAvailable:":
			avail, haveAvail = v, true
		case "MemFree:":
			free = v
		case "Buffers:":
			buffers = v
		case "Cached:":
			cached = v
		}
	}
	if total == 0 {
		return 0, 0, fmt.Errorf("health: no MemTotal in %s", path)
	}
	if !haveAvail {
		avail = free + buffers + cached
	}
	return total, avail, nil
}

func (c *Collector) temps() []Temp {
	zs, _ := filepath.Glob(c.sys("class", "thermal", "thermal_zone*"))
	sort.Strings(zs)
	var out []Temp
	for _, z := range zs {
		b, err := os.ReadFile(filepath.Join(z, "temp"))
		if err != nil {
			continue
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
		if err != nil {
			continue
		}
		typ, _ := os.ReadFile(filepath.Join(z, "type"))
		out = append(out, Temp{Zone: filepath.Base(z), Type: strings.TrimSpace(string(typ)), Celsius: v / 1000})
	}
	return out
}

func (c *Collector) throttle() (*Throttle, error) {
	b, err := os.ReadFile(c.sys("devices", "platform", "soc", "soc:firmware", "get_throttled"))
	source := "sysfs"
	var raw string
	if err == nil {
		raw = string(b)
	} else {
		source = "vcgencmd"
		run := c.Vcgencmd
		if run == nil {
			if _, lerr := exec.LookPath("vcgencmd"); lerr != nil {
				return c.hwmonThrottle() // no vcgencmd: try the rpi_volt hwmon driver
			}
			run = func() (string, error) {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				out, err := exec.CommandContext(ctx, "vcgencmd", "get_throttled").Output()
				return string(out), err
			}
		}
		raw, err = run()
		if err != nil {
			// vcgencmd often cannot open /dev/vcio in a sandboxed unit.
			if t, _ := c.hwmonThrottle(); t != nil {
				return t, nil
			}
			return nil, fmt.Errorf("health: vcgencmd: %w", err)
		}
	}
	v, err := ParseThrottled(raw)
	if err != nil {
		return nil, err
	}
	t := DecodeThrottled(v)
	t.Source = source
	return &t, nil
}

// hwmonThrottle reads the rpi_volt hwmon driver (kernel 6.x, no firmware
// sysfs file): in0_lcrit_alarm is 1 while under-voltage is active. The
// "occurred since boot" flag is tracked in-process (it starts at agent start).
// Returns nil, nil when there is no rpi_volt device.
func (c *Collector) hwmonThrottle() (*Throttle, error) {
	dirs, _ := filepath.Glob(c.sys("class", "hwmon", "hwmon*"))
	sort.Strings(dirs)
	for _, d := range dirs {
		name, err := os.ReadFile(filepath.Join(d, "name"))
		if err != nil || strings.TrimSpace(string(name)) != "rpi_volt" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(d, "in0_lcrit_alarm"))
		if err != nil {
			return nil, fmt.Errorf("health: rpi_volt: %w", err)
		}
		a, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil {
			return nil, fmt.Errorf("health: rpi_volt alarm %q: %w", strings.TrimSpace(string(b)), err)
		}
		now := a != 0
		if now {
			c.uvSeen = true
		}
		t := Throttle{UnderVoltage: now, UnderVoltageOccurred: c.uvSeen, Source: "hwmon", Partial: true}
		if t.UnderVoltage {
			t.Raw |= 1 << 0
		}
		if t.UnderVoltageOccurred {
			t.Raw |= 1 << 16
		}
		return &t, nil
	}
	return nil, nil
}

func (c *Collector) netIfs() ([]NetIf, error) {
	list := c.Interfaces
	if list == nil {
		list = net.Interfaces
	}
	ifs, err := list()
	if err != nil {
		return nil, err
	}
	out := make([]NetIf, 0, len(ifs))
	for _, i := range ifs {
		n := NetIf{Name: i.Name, MAC: i.HardwareAddr.String(), Up: i.Flags&net.FlagUp != 0, MTU: i.MTU}
		dir := c.sys("class", "net", i.Name)
		if b, err := os.ReadFile(filepath.Join(dir, "operstate")); err == nil {
			n.OperState = strings.TrimSpace(string(b))
		}
		if b, err := os.ReadFile(filepath.Join(dir, "speed")); err == nil {
			if v, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && v > 0 {
				n.SpeedMbps = v
			}
		}
		if addrs, err := i.Addrs(); err == nil {
			for _, a := range addrs {
				n.Addrs = append(n.Addrs, a.String())
			}
		}
		out = append(out, n)
	}
	return out, nil
}

func (c *Collector) defaults() {
	if c.TempHighC == 0 {
		c.TempHighC = 80
	}
	if c.MemLowPct == 0 {
		c.MemLowPct = 5
	}
	if c.StorageHighPct == 0 {
		c.StorageHighPct = 90
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// Collect takes one sample, emits transition events and stores it as Latest.
func (c *Collector) Collect() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.defaults()
	s := Snapshot{TS: time.Now().UTC(), Conditions: map[string]bool{}}
	errf := func(what string, err error) {
		s.CollectErrors = append(s.CollectErrors, what+": "+err.Error())
	}
	if cur, err := readCPU(c.proc("stat")); err == nil {
		if c.prevCPU != nil {
			s.CPUPercent = cpuPercent(c.prevCPU, cur)
		}
		c.prevCPU = cur
	} else {
		errf("cpu", err)
	}
	if t, a, err := readMeminfo(c.proc("meminfo")); err == nil {
		s.MemTotalBytes, s.MemAvailBytes = t, a
		s.Conditions["memory_low"] = float64(a)*100/float64(t) < c.MemLowPct
	} else {
		errf("mem", err)
	}
	s.Temps = c.temps()
	hot := false
	for _, t := range s.Temps {
		if t.Celsius >= c.TempHighC {
			hot = true
		}
	}
	if len(s.Temps) > 0 {
		s.Conditions["temperature_high"] = hot
	}
	paths := c.StoragePaths
	if len(paths) == 0 {
		paths = []string{"/"}
	}
	full := false
	for _, p := range paths {
		st := statfs(p)
		if st.Error == "" && st.UsedPct >= c.StorageHighPct {
			full = true
		}
		s.Storage = append(s.Storage, st)
	}
	s.Conditions["storage_low"] = full
	if t, err := c.throttle(); err != nil {
		errf("throttle", err)
	} else if t != nil {
		s.Throttle = t
		s.Conditions["undervoltage"] = t.UnderVoltage
		s.Conditions["freq_capped"] = t.FreqCapped
		s.Conditions["throttled"] = t.Throttled
		s.Conditions["soft_temp_limit"] = t.SoftTempLimit
	}
	if n, err := c.netIfs(); err == nil {
		s.Net = n
	} else {
		errf("net", err)
	}
	c.transitionsLocked(s)
	c.latest = s
	return s
}

func (c *Collector) transitionsLocked(s Snapshot) {
	if c.conds == nil {
		c.conds = map[string]bool{}
	}
	names := make([]string, 0, len(s.Conditions))
	for k := range s.Conditions {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		v := s.Conditions[k]
		if c.conds[k] == v {
			continue
		}
		c.conds[k] = v
		typ := "health." + k
		if !v {
			typ += ".cleared"
		}
		c.Logger.Info("health transition", "condition", k, "active", v)
		if c.Emit != nil {
			c.Emit(typ, "", map[string]any{"active": v})
		}
	}
}

// Latest returns the last sample.
func (c *Collector) Latest() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.latest
}

// Status maps the latest sample to "ok" or "degraded" plus check strings.
func (c *Collector) Status() (string, map[string]string) {
	s := c.Latest()
	checks := map[string]string{}
	status := "ok"
	for k, v := range s.Conditions {
		if v {
			checks[k] = "active"
			status = "degraded"
		}
	}
	if s.MemTotalBytes > 0 {
		checks["mem_available"] = fmt.Sprintf("%d MiB", s.MemAvailBytes>>20)
	}
	checks["cpu"] = fmt.Sprintf("%.1f%%", s.CPUPercent)
	return status, checks
}

// Run samples every interval until ctx is done.
func (c *Collector) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	c.Collect()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.Collect()
		}
	}
}
