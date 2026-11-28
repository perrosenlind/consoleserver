// Package health is the app-side system health monitor (§76, §80, §42).
//
// It polls the host agent's health snapshot (CPU, RAM, temperature, storage,
// interfaces, Raspberry Pi throttling/undervoltage bits), the USB topology
// and the health of the csd services, consumes agent HostEvents
// (usb.unstable/stable, adapter.removed/reconnected, health.*), derives
// conditions with configurable thresholds, hysteresis and sustain counts,
// publishes an event on every condition transition and routes them to
// notification targets with rate limiting. A bounded in-memory time series
// (default 24 h at 1 min resolution) feeds dashboard sparklines.
//
// The package imports only the standard library and internal/contracts.
package health

import (
	"context"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Throttle mirrors the agent's decoded get_throttled bitmask.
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
	Source                string `json:"source,omitempty"`
	Partial               bool   `json:"partial,omitempty"`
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
	FreeBytes  uint64  `json:"free_bytes"`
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

// AgentSnapshot mirrors the body of the agent's GET /agent/v1/health/system
// (internal/agent/health.Snapshot); it decodes the same JSON.
type AgentSnapshot struct {
	TS            time.Time       `json:"ts"`
	CPUPercent    float64         `json:"cpu_percent"`
	MemTotalBytes uint64          `json:"mem_total_bytes"`
	MemAvailBytes uint64          `json:"mem_available_bytes"`
	Temps         []Temp          `json:"temps,omitempty"`
	Storage       []Storage       `json:"storage,omitempty"`
	Throttle      *Throttle       `json:"throttle,omitempty"`
	Net           []NetIf         `json:"net,omitempty"`
	Conditions    map[string]bool `json:"conditions,omitempty"`
	CollectErrors []string        `json:"collect_errors,omitempty"`
}

// AgentHealthSource returns the agent's current health snapshot.
type AgentHealthSource interface {
	SystemHealth(ctx context.Context) (AgentSnapshot, error)
}

// AgentHealthFunc adapts a function to AgentHealthSource.
type AgentHealthFunc func(ctx context.Context) (AgentSnapshot, error)

// SystemHealth implements AgentHealthSource.
func (f AgentHealthFunc) SystemHealth(ctx context.Context) (AgentSnapshot, error) { return f(ctx) }

// AgentEventsSource long-polls agent host events with seq > since.
// *agentclient.Client satisfies it.
type AgentEventsSource interface {
	Events(ctx context.Context, since uint64, wait time.Duration) ([]contracts.HostEvent, error)
}

// USBSource returns the physical USB topology. *agentclient.Client satisfies it.
type USBSource interface {
	USBTopology(ctx context.Context) (contracts.USBNode, error)
}

// ServiceHealthSource reports the health of csd components (broker, app,
// agent, ...). An unreachable component should be reported with status
// "failing" rather than omitted.
type ServiceHealthSource interface {
	ServiceHealth(ctx context.Context) []contracts.Health
}

// ServiceHealthFunc adapts a function to ServiceHealthSource.
type ServiceHealthFunc func(ctx context.Context) []contracts.Health

// ServiceHealth implements ServiceHealthSource.
func (f ServiceHealthFunc) ServiceHealth(ctx context.Context) []contracts.Health { return f(ctx) }

// EventPublisher publishes system events. events.Publisher satisfies it.
type EventPublisher interface {
	Publish(ctx context.Context, ev contracts.Event) (contracts.Event, error)
}

// Notifier delivers an event to a notification target. *notify.Service
// satisfies it (Notify never blocks).
type Notifier interface {
	Notify(ctx context.Context, targetID string, ev contracts.Event) error
}

// ThresholdStore persists thresholds as JSON. *db.SettingsRepo satisfies it;
// Get must return a contracts.Error with code not_found for a missing key.
type ThresholdStore interface {
	Get(ctx context.Context, key string, out any) error
	Set(ctx context.Context, key string, v any) error
}

// Clock abstracts time for tests.
type Clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
	NewTicker(d time.Duration) Ticker
}

// Ticker is the subset of *time.Ticker used.
type Ticker interface {
	C() <-chan time.Time
	Stop()
}

type realClock struct{}

func (realClock) Now() time.Time                         { return time.Now().UTC() }
func (realClock) After(d time.Duration) <-chan time.Time { return time.After(d) }
func (realClock) NewTicker(d time.Duration) Ticker       { return realTicker{time.NewTicker(d)} }

type realTicker struct{ t *time.Ticker }

func (t realTicker) C() <-chan time.Time { return t.t.C }
func (t realTicker) Stop()               { t.t.Stop() }
