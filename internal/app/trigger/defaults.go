package trigger

import (
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Vendor-neutral default categories.
const (
	CategoryKernelPanic = "kernel_panic"
	CategoryHAFailover  = "ha_failover"
	CategoryLinkDown    = "link_down"
	CategoryCrash       = "crash"
	CategoryReboot      = "reboot"
)

// DefaultTriggers returns the built-in, vendor-neutral triggers. Each also
// evaluates vendor-provided patterns of its category for the session vendor.
// They only create events (cheap) and have a 60 s cooldown per session/host.
func DefaultTriggers() []Trigger {
	mk := func(id, name, cat, sev, re string) Trigger {
		return Trigger{
			ID: "builtin." + id, Name: name, Enabled: true, Builtin: true,
			Sources:   []SourceKind{SourceConsole, SourceSyslog},
			Condition: Condition{Type: MatchRegex, Pattern: re, CaseInsensitive: true, VendorCategory: cat},
			Limits:    Limits{Cooldown: contracts.Duration(60 * time.Second)},
			Severity:  sev,
			Actions:   []ActionSpec{{Type: "create_event"}},
		}
	}
	return []Trigger{
		mk("kernel_panic", "Kernel panic", CategoryKernelPanic, "critical",
			`kernel panic|\boops: |\bBUG: unable to handle|\bnot syncing\b`),
		mk("ha_failover", "HA failover", CategoryHAFailover, "warning",
			`\b(ha|vrrp|hsrp|carp|cluster|redundancy)\b.*\b(failover|state chang\w*|became (master|primary|active)|transition\w* to (master|primary|active|backup))`),
		mk("link_down", "Link down", CategoryLinkDown, "warning",
			`\blink (is )?down\b|changed state to down|\bcarrier (lost|down)\b|\blink status\b.*\bdown\b`),
		mk("crash", "Process crash", CategoryCrash, "error",
			`segmentation fault|core dumped|\bpanic: |watchdog (timeout|reset)|assertion .*failed|traceback \(most recent call last\)`),
		mk("reboot", "Reboot", CategoryReboot, "notice",
			`\brebooting\b|system is going down|restarting system|\bu-boot \d|starting kernel \.\.\.`),
	}
}
