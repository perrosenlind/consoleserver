package health

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestDecodeThrottled(t *testing.T) {
	cases := []struct {
		v    uint32
		want Throttle
	}{
		{0, Throttle{}},
		{0x1, Throttle{Raw: 0x1, UnderVoltage: true}},
		{0x2, Throttle{Raw: 0x2, FreqCapped: true}},
		{0x4, Throttle{Raw: 0x4, Throttled: true}},
		{0x8, Throttle{Raw: 0x8, SoftTempLimit: true}},
		{0x10000, Throttle{Raw: 0x10000, UnderVoltageOccurred: true}},
		{0x50005, Throttle{Raw: 0x50005, UnderVoltage: true, Throttled: true, UnderVoltageOccurred: true, ThrottledOccurred: true}},
		{0xF000F, Throttle{Raw: 0xF000F, UnderVoltage: true, FreqCapped: true, Throttled: true, SoftTempLimit: true,
			UnderVoltageOccurred: true, FreqCappedOccurred: true, ThrottledOccurred: true, SoftTempLimitOccurred: true}},
		{0x20000, Throttle{Raw: 0x20000, FreqCappedOccurred: true}},
		{0x80000, Throttle{Raw: 0x80000, SoftTempLimitOccurred: true}},
	}
	for _, c := range cases {
		if got := DecodeThrottled(c.v); got != c.want {
			t.Errorf("0x%x: %+v", c.v, got)
		}
	}
}

func TestParseThrottled(t *testing.T) {
	ok := map[string]uint32{"throttled=0x50005\n": 0x50005, "0x0": 0, "50005": 0x50005, " 0X8 ": 8, "e0000": 0xe0000}
	for in, want := range ok {
		v, err := ParseThrottled(in)
		if err != nil || v != want {
			t.Errorf("%q: %x %v", in, v, err)
		}
	}
	for _, in := range []string{"", "throttled=", "zz", "0x1ffffffff"} {
		if _, err := ParseThrottled(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestCPUPercent(t *testing.T) {
	prev := []uint64{100, 0, 100, 700, 100, 0, 0}
	cur := []uint64{200, 0, 200, 1300, 200, 0, 0} // busy +200, idle+iowait +700
	if got := cpuPercent(prev, cur); math.Abs(got-22.2222) > 0.01 {
		t.Fatalf("%v", got)
	}
	if cpuPercent(nil, cur) != 0 || cpuPercent(cur, cur) != 0 {
		t.Fatal("degenerate")
	}
	// counter reset (cur < prev) ignored
	if got := cpuPercent([]uint64{500, 0, 0, 500}, []uint64{100, 0, 0, 600}); got != 0 {
		t.Fatalf("%v", got)
	}
}

func write(t *testing.T, root, path, content string) {
	t.Helper()
	p := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReadFilesErrors(t *testing.T) {
	d := t.TempDir()
	if _, err := readCPU(filepath.Join(d, "nope")); err == nil {
		t.Fatal("missing")
	}
	write(t, d, "stat1", "intr 1 2 3\n")
	if _, err := readCPU(filepath.Join(d, "stat1")); err == nil {
		t.Fatal("no cpu line")
	}
	write(t, d, "stat2", "cpu 1 2 x 4 5\n")
	if _, err := readCPU(filepath.Join(d, "stat2")); err == nil {
		t.Fatal("bad field")
	}
	if _, _, err := readMeminfo(filepath.Join(d, "nope")); err == nil {
		t.Fatal("missing")
	}
	write(t, d, "mem1", "Foo: 1 kB\n")
	if _, _, err := readMeminfo(filepath.Join(d, "mem1")); err == nil {
		t.Fatal("no total")
	}
	// old kernels without MemAvailable
	write(t, d, "mem2", "MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 50 kB\nbad\nX: y kB\n")
	tot, av, err := readMeminfo(filepath.Join(d, "mem2"))
	if err != nil || tot != 1000*1024 || av != 200*1024 {
		t.Fatalf("%d %d %v", tot, av, err)
	}
}

type evs struct {
	mu sync.Mutex
	l  []string
}

func (e *evs) emit(typ, _ string, _ map[string]any) {
	e.mu.Lock()
	e.l = append(e.l, typ)
	e.mu.Unlock()
}

func (e *evs) take() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	l := e.l
	e.l = nil
	return l
}

func fakeHost(t *testing.T) (proc, sys string) {
	proc, sys = t.TempDir(), t.TempDir()
	write(t, proc, "stat", "cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 1 2 3 4 5\n")
	write(t, proc, "meminfo", "MemTotal:  948304 kB\nMemFree: 100000 kB\nMemAvailable:  500000 kB\n")
	write(t, sys, "class/thermal/thermal_zone0/temp", "48312\n")
	write(t, sys, "class/thermal/thermal_zone0/type", "cpu-thermal\n")
	write(t, sys, "class/thermal/thermal_zone1/temp", "garbage\n")
	write(t, sys, "devices/platform/soc/soc:firmware/get_throttled", "0\n")
	write(t, sys, "class/net/eth0/operstate", "up\n")
	write(t, sys, "class/net/eth0/speed", "100\n")
	return
}

func fakeIfs() ([]net.Interface, error) {
	return []net.Interface{
		{Index: 99999, Name: "eth0", MTU: 1500, Flags: net.FlagUp, HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}},
		{Index: 99998, Name: "wlan0", MTU: 1500},
	}, nil
}

func TestCollectAndTransitions(t *testing.T) {
	proc, sys := fakeHost(t)
	e := &evs{}
	c := &Collector{ProcRoot: proc, SysRoot: sys, StoragePaths: []string{t.TempDir(), filepath.Join(t.TempDir(), "missing")},
		Interfaces: fakeIfs, Emit: e.emit, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s := c.Collect()
	if s.CPUPercent != 0 {
		t.Fatal("first sample cpu must be 0")
	}
	if s.MemTotalBytes != 948304*1024 || s.MemAvailBytes != 500000*1024 {
		t.Fatalf("mem %+v", s)
	}
	if len(s.Temps) != 1 || s.Temps[0].Celsius != 48.312 || s.Temps[0].Type != "cpu-thermal" {
		t.Fatalf("temps %+v", s.Temps)
	}
	if s.Throttle == nil || s.Throttle.Raw != 0 {
		t.Fatal("throttle")
	}
	if len(s.Storage) != 2 || s.Storage[0].TotalBytes == 0 || s.Storage[1].Error == "" {
		t.Fatalf("storage %+v", s.Storage)
	}
	if len(s.Net) != 2 || s.Net[0].OperState != "up" || s.Net[0].SpeedMbps != 100 || !s.Net[0].Up || s.Net[1].Up {
		t.Fatalf("net %+v", s.Net)
	}
	if got := e.take(); len(got) != 0 {
		t.Fatalf("no transitions expected initially (all false): %v", got)
	}
	if st, _ := c.Status(); st != "ok" {
		t.Fatal(st)
	}

	// Under-voltage + hot + cpu busy.
	write(t, proc, "stat", "cpu  200 0 200 1300 200 0 0 0 0 0\n")
	write(t, sys, "devices/platform/soc/soc:firmware/get_throttled", "50005\n")
	write(t, sys, "class/thermal/thermal_zone0/temp", "85000\n")
	s = c.Collect()
	if math.Abs(s.CPUPercent-22.22) > 0.1 {
		t.Fatalf("cpu %v", s.CPUPercent)
	}
	got := e.take()
	want := []string{"health.temperature_high", "health.throttled", "health.undervoltage"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%v", got)
		}
	}
	st, checks := c.Status()
	if st != "degraded" || checks["undervoltage"] != "active" || checks["cpu"] == "" {
		t.Fatalf("%s %v", st, checks)
	}
	// unchanged: no events
	c.Collect()
	if len(e.take()) != 0 {
		t.Fatal("repeat events")
	}
	// clears ("has occurred" bits alone don't keep the condition active)
	write(t, sys, "devices/platform/soc/soc:firmware/get_throttled", "50000\n")
	c.Collect()
	if got := e.take(); len(got) != 2 || got[0] != "health.throttled.cleared" {
		t.Fatalf("%v", got)
	}
	if c.Latest().Throttle.UnderVoltageOccurred != true {
		t.Fatal("occurred bit")
	}
}

func TestThrottleSources(t *testing.T) {
	proc, sys := fakeHost(t)
	os.Remove(filepath.Join(sys, "devices/platform/soc/soc:firmware/get_throttled"))
	c := &Collector{ProcRoot: proc, SysRoot: sys, Interfaces: fakeIfs,
		Vcgencmd: func() (string, error) { return "throttled=0x1\n", nil }}
	if s := c.Collect(); s.Throttle == nil || !s.Throttle.UnderVoltage {
		t.Fatal("vcgencmd path")
	}
	c.Vcgencmd = func() (string, error) { return "", errors.New("no firmware") }
	if s := c.Collect(); s.Throttle != nil || len(s.CollectErrors) != 1 {
		t.Fatalf("%+v", s.CollectErrors)
	}
	c.Vcgencmd = func() (string, error) { return "junk", nil }
	if s := c.Collect(); len(s.CollectErrors) != 1 {
		t.Fatal("parse error not reported")
	}
}

func TestCollectMissingEverything(t *testing.T) {
	c := &Collector{ProcRoot: t.TempDir(), SysRoot: t.TempDir(),
		Interfaces: func() ([]net.Interface, error) { return nil, errors.New("x") },
		Vcgencmd:   func() (string, error) { return "0x0", nil }}
	s := c.Collect()
	if len(s.CollectErrors) != 3 { // cpu, mem, net
		t.Fatalf("%v", s.CollectErrors)
	}
	// default interface lister works on the host
	c2 := &Collector{ProcRoot: t.TempDir(), SysRoot: t.TempDir(), Vcgencmd: func() (string, error) { return "0", nil }}
	if s := c2.Collect(); len(s.Storage) != 1 || s.Storage[0].Path != "/" {
		t.Fatal("default storage path")
	}
}

func TestRun(t *testing.T) {
	proc, sys := fakeHost(t)
	c := &Collector{ProcRoot: proc, SysRoot: sys, Interfaces: fakeIfs}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	c.Run(ctx, 10*time.Millisecond)
	if c.Latest().TS.IsZero() {
		t.Fatal("no sample")
	}
}

func hwmonHost(t *testing.T, alarm string) (proc, sys string) {
	proc, sys = fakeHost(t)
	os.Remove(filepath.Join(sys, "devices/platform/soc/soc:firmware/get_throttled"))
	write(t, sys, "class/hwmon/hwmon0/name", "cpu_thermal\n")
	write(t, sys, "class/hwmon/hwmon1/name", "rpi_volt\n")
	if alarm != "" {
		write(t, sys, "class/hwmon/hwmon1/in0_lcrit_alarm", alarm)
	}
	return
}

func TestThrottleHwmonFallback(t *testing.T) {
	proc, sys := hwmonHost(t, "0\n")
	// vcgencmd unusable (e.g. /dev/vcio denied) -> hwmon is used.
	c := &Collector{ProcRoot: proc, SysRoot: sys, Interfaces: fakeIfs,
		Vcgencmd: func() (string, error) { return "", errors.New("vcio denied") }}
	s := c.Collect()
	th := s.Throttle
	if th == nil || th.Source != "hwmon" || !th.Partial || th.UnderVoltage || th.UnderVoltageOccurred || th.Raw != 0 {
		t.Fatalf("clear: %+v %v", th, s.CollectErrors)
	}
	if len(s.CollectErrors) != 0 || s.Conditions["undervoltage"] {
		t.Fatalf("%v %v", s.CollectErrors, s.Conditions)
	}
	write(t, sys, "class/hwmon/hwmon1/in0_lcrit_alarm", "1\n")
	s = c.Collect()
	if th = s.Throttle; !th.UnderVoltage || !th.UnderVoltageOccurred || th.Raw != 1<<16|1 || !s.Conditions["undervoltage"] {
		t.Fatalf("active: %+v", th)
	}
	write(t, sys, "class/hwmon/hwmon1/in0_lcrit_alarm", "0\n")
	if th = c.Collect().Throttle; th.UnderVoltage || !th.UnderVoltageOccurred || th.Raw != 1<<16 {
		t.Fatalf("occurred must stick: %+v", th)
	}
}

func TestThrottleHwmonWithoutVcgencmd(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no vcgencmd
	proc, sys := hwmonHost(t, "1\n")
	c := &Collector{ProcRoot: proc, SysRoot: sys, Interfaces: fakeIfs}
	if th := c.Collect().Throttle; th == nil || th.Source != "hwmon" || !th.UnderVoltage {
		t.Fatalf("%+v", th)
	}
	// No rpi_volt device at all: not an error, no throttle.
	proc, sys = fakeHost(t)
	os.Remove(filepath.Join(sys, "devices/platform/soc/soc:firmware/get_throttled"))
	c = &Collector{ProcRoot: proc, SysRoot: sys, Interfaces: fakeIfs}
	if s := c.Collect(); s.Throttle != nil || len(s.CollectErrors) != 0 {
		t.Fatalf("%+v %v", s.Throttle, s.CollectErrors)
	}
}

func TestThrottleHwmonBadFiles(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	proc, sys := hwmonHost(t, "")
	c := &Collector{ProcRoot: proc, SysRoot: sys, Interfaces: fakeIfs}
	if s := c.Collect(); s.Throttle != nil || len(s.CollectErrors) != 1 {
		t.Fatalf("missing alarm: %v", s.CollectErrors)
	}
	write(t, sys, "class/hwmon/hwmon1/in0_lcrit_alarm", "x\n")
	if s := c.Collect(); s.Throttle != nil || len(s.CollectErrors) != 1 {
		t.Fatalf("bad alarm: %v", s.CollectErrors)
	}
}

func TestThrottleSourceReported(t *testing.T) {
	proc, sys := fakeHost(t)
	c := &Collector{ProcRoot: proc, SysRoot: sys, Interfaces: fakeIfs}
	if th := c.Collect().Throttle; th.Source != "sysfs" || th.Partial {
		t.Fatalf("%+v", th)
	}
	os.Remove(filepath.Join(sys, "devices/platform/soc/soc:firmware/get_throttled"))
	c.Vcgencmd = func() (string, error) { return "0x0", nil }
	if th := c.Collect().Throttle; th.Source != "vcgencmd" {
		t.Fatalf("%+v", th)
	}
}
