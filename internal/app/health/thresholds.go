package health

import (
	"fmt"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Thresholds configures condition derivation and notification routing.
// PUT merges the request body onto the current values, so partial updates
// keep unspecified fields.
type Thresholds struct {
	TempWarnC float64 `json:"temp_warn_c"`
	TempCritC float64 `json:"temp_crit_c"`
	TempHystC float64 `json:"temp_hysteresis_c"`

	MemAvailWarnMiB float64 `json:"mem_avail_warn_mib"` // available RAM below this => warning
	MemAvailCritMiB float64 `json:"mem_avail_crit_mib"` // available RAM below this => critical
	MemHystMiB      float64 `json:"mem_hysteresis_mib"`

	DiskWarnPct float64 `json:"disk_warn_pct"` // used % of any storage path
	DiskCritPct float64 `json:"disk_crit_pct"`
	DiskHystPct float64 `json:"disk_hysteresis_pct"`

	CPUWarnPct float64 `json:"cpu_warn_pct"` // 0 disables the cpu condition
	CPUHystPct float64 `json:"cpu_hysteresis_pct"`

	// Sustain is the number of consecutive samples a metric must stay at a
	// new level before the condition changes (both raise and clear).
	Sustain int `json:"sustain"`

	Undervoltage         bool `json:"undervoltage"`          // alert on current undervoltage (critical)
	UndervoltageOccurred bool `json:"undervoltage_occurred"` // alert on the sticky "has occurred since boot" bit (warning)
	Throttling           bool `json:"throttling"`            // alert on throttling/frequency capping/soft temp limit
	USBInstability       bool `json:"usb_instability"`       // alert on unstable USB paths and flapping adapters

	AdapterFlapCount  int                `json:"adapter_flap_count"`  // removals+reconnects within window
	AdapterFlapWindow contracts.Duration `json:"adapter_flap_window"` // sliding window
	AgentFailures     int                `json:"agent_failures"`      // consecutive failed polls => agent_unreachable

	NotifyTargets     []string           `json:"notify_targets"`      // notification target ids; empty = no direct notifications
	NotifyMinSeverity string             `json:"notify_min_severity"` // notice | warning | error | critical
	NotifyInterval    contracts.Duration `json:"notify_interval"`     // min interval per condition (escalations bypass)
	NotifyMaxPerHour  int                `json:"notify_max_per_hour"` // global cap
}

// DefaultThresholds are tuned for a Raspberry Pi 3 (905 MB RAM, SD card).
func DefaultThresholds() Thresholds {
	return Thresholds{
		TempWarnC: 70, TempCritC: 80, TempHystC: 3,
		MemAvailWarnMiB: 96, MemAvailCritMiB: 48, MemHystMiB: 16,
		DiskWarnPct: 85, DiskCritPct: 95, DiskHystPct: 2,
		CPUWarnPct: 95, CPUHystPct: 10,
		Sustain:      2,
		Undervoltage: true, UndervoltageOccurred: true, Throttling: true, USBInstability: true,
		AdapterFlapCount: 3, AdapterFlapWindow: contracts.Duration(10 * time.Minute),
		AgentFailures:     3,
		NotifyTargets:     []string{},
		NotifyMinSeverity: "warning",
		NotifyInterval:    contracts.Duration(15 * time.Minute),
		NotifyMaxPerHour:  20,
	}
}

var severityRank = map[string]int{"debug": 0, "info": 1, "notice": 2, "warning": 3, "error": 4, "critical": 5}

const maxTargets = 16

// Validate checks ranges and ordering.
func (t Thresholds) Validate() error {
	bad := func(msg string) error { return contracts.Errf(contracts.ErrInvalid, "thresholds: "+msg) }
	pct := func(name string, v float64) error {
		if v < 0 || v > 100 {
			return bad(fmt.Sprintf("%s must be within 0..100", name))
		}
		return nil
	}
	for name, v := range map[string]float64{"disk_warn_pct": t.DiskWarnPct, "disk_crit_pct": t.DiskCritPct,
		"disk_hysteresis_pct": t.DiskHystPct, "cpu_warn_pct": t.CPUWarnPct, "cpu_hysteresis_pct": t.CPUHystPct} {
		if err := pct(name, v); err != nil {
			return err
		}
	}
	switch {
	case t.TempWarnC <= 0 || t.TempCritC < t.TempWarnC || t.TempCritC > 150:
		return bad("need 0 < temp_warn_c <= temp_crit_c <= 150")
	case t.MemAvailCritMiB < 0 || t.MemAvailWarnMiB < t.MemAvailCritMiB:
		return bad("need 0 <= mem_avail_crit_mib <= mem_avail_warn_mib")
	case t.DiskWarnPct <= 0 || t.DiskCritPct < t.DiskWarnPct:
		return bad("need 0 < disk_warn_pct <= disk_crit_pct")
	case t.TempHystC < 0 || t.MemHystMiB < 0:
		return bad("hysteresis must not be negative")
	case t.Sustain < 1 || t.Sustain > 60:
		return bad("sustain must be within 1..60")
	case t.AdapterFlapCount < 1 || t.AdapterFlapCount > 100:
		return bad("adapter_flap_count must be within 1..100")
	case time.Duration(t.AdapterFlapWindow) < time.Minute || time.Duration(t.AdapterFlapWindow) > 24*time.Hour:
		return bad("adapter_flap_window must be within 1m..24h")
	case t.AgentFailures < 1 || t.AgentFailures > 100:
		return bad("agent_failures must be within 1..100")
	case len(t.NotifyTargets) > maxTargets:
		return bad(fmt.Sprintf("at most %d notify_targets", maxTargets))
	case time.Duration(t.NotifyInterval) < 0 || time.Duration(t.NotifyInterval) > 24*time.Hour:
		return bad("notify_interval must be within 0..24h")
	case t.NotifyMaxPerHour < 1 || t.NotifyMaxPerHour > 1000:
		return bad("notify_max_per_hour must be within 1..1000")
	}
	if r, ok := severityRank[t.NotifyMinSeverity]; !ok || r < severityRank["notice"] {
		return bad("notify_min_severity must be notice, warning, error or critical")
	}
	for _, id := range t.NotifyTargets {
		if id == "" || len(id) > 128 {
			return bad("invalid notify target id")
		}
	}
	return nil
}

func (t Thresholds) clone() Thresholds {
	t.NotifyTargets = append([]string{}, t.NotifyTargets...)
	return t
}
