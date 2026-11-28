package usb

import (
	"bytes"
	"context"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Event types emitted by Monitor.
const (
	EvAdapterAdded       = "adapter.added"
	EvAdapterRemoved     = "adapter.removed"
	EvAdapterReconnected = "adapter.reconnected"
	EvUnstable           = "usb.unstable"
	EvStable             = "usb.stable"
)

// Monitor tracks present adapters and emits hotplug events.
type Monitor struct {
	Scanner     *Scanner
	Instability *Instability
	Emit        func(typ, key string, data map[string]any)
	// OnChange is called after a scan that added or re-added adapters (e.g.
	// to kick the port manager into reopening gone ports).
	OnChange func(added []Adapter)
	Rescan   time.Duration // periodic rescan (default 10s)
	Debounce time.Duration // uevent debounce (default 300ms)
	// IdentifyGrace suppresses instability accounting this long after an
	// Identify run ends (default 10s).
	IdentifyGrace time.Duration
	Logger        *slog.Logger
	// Uevents overrides the hotplug source (tests); nil uses netlink on Linux.
	Uevents func(ctx context.Context) (<-chan struct{}, error)
	now     func() time.Time

	mu          sync.Mutex
	cur         map[string]Adapter
	seen        map[string]bool // keys ever seen (bounded by maxSeen)
	identifying map[string]time.Time
	scanned     bool
}

const maxSeen = 8192

func (m *Monitor) init() {
	if m.cur == nil {
		m.cur = map[string]Adapter{}
		m.seen = map[string]bool{}
		m.identifying = map[string]time.Time{}
	}
	if m.now == nil {
		m.now = contracts.Now
	}
	if m.Logger == nil {
		m.Logger = slog.Default()
	}
	if m.Instability == nil {
		m.Instability = &Instability{}
	}
	if m.IdentifyGrace <= 0 {
		m.IdentifyGrace = 10 * time.Second
	}
}

func (m *Monitor) emit(typ, key string, data map[string]any) {
	if m.Emit != nil {
		m.Emit(typ, key, data)
	}
}

// IdentifyStart/IdentifyEnd mark a USB path as being identified.
func (m *Monitor) IdentifyStart(path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.init()
	m.identifying[path] = time.Time{} // zero = in progress
}

func (m *Monitor) IdentifyEnd(path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.init()
	m.identifying[path] = m.now().Add(m.IdentifyGrace)
}

func (m *Monitor) suppressedLocked(path string, now time.Time) bool {
	until, ok := m.identifying[path]
	if !ok {
		return false
	}
	if until.IsZero() || now.Before(until) {
		return true
	}
	delete(m.identifying, path)
	return false
}

func adapterData(a Adapter) map[string]any {
	d := map[string]any{"dev_node": a.DevNode}
	if a.Identity.USBPath != "" {
		d["usb_path"] = a.Identity.USBPath
	}
	if a.Identity.VendorID != "" {
		d["vendor_id"], d["product_id"] = a.Identity.VendorID, a.Identity.ProductID
	}
	return d
}

// Scan rescans sysfs and emits added/removed/reconnected events.
func (m *Monitor) Scan() error {
	as, err := m.Scanner.Adapters()
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.init()
	now := m.now()
	first := !m.scanned
	m.scanned = true
	next := make(map[string]Adapter, len(as))
	for _, a := range as {
		next[a.Identity.Key] = a
	}
	type ev struct {
		typ, key string
		data     map[string]any
	}
	var evs []ev
	var added []Adapter
	for k, a := range next {
		old, was := m.cur[k]
		if was && old.DevNode == a.DevNode {
			continue
		}
		added = append(added, a)
		switch {
		case first:
			// initial inventory: report as added without "reconnected" semantics
			evs = append(evs, ev{EvAdapterAdded, k, adapterData(a)})
		case was:
			// node changed without us noticing removal
			evs = append(evs, ev{EvAdapterReconnected, k, adapterData(a)})
		case m.seen[k]:
			evs = append(evs, ev{EvAdapterReconnected, k, adapterData(a)})
		default:
			evs = append(evs, ev{EvAdapterAdded, k, adapterData(a)})
		}
		if len(m.seen) < maxSeen {
			m.seen[k] = true
		}
	}
	for k, a := range m.cur {
		if _, ok := next[k]; ok {
			continue
		}
		evs = append(evs, ev{EvAdapterRemoved, k, adapterData(a)})
		if a.Platform || m.suppressedLocked(a.Identity.USBPath, now) {
			continue
		}
		for _, s := range m.Instability.Record(k, a.Identity.USBPath, now) {
			kind, val, _ := strings.Cut(s, ":")
			evs = append(evs, ev{EvUnstable, k, map[string]any{"scope": kind, "subject": val,
				"window": m.Instability.Window.String(), "threshold": m.Instability.Threshold}})
		}
	}
	for _, s := range m.Instability.Sweep(now) {
		kind, val, _ := strings.Cut(s, ":")
		key := ""
		if kind == "adapter" {
			key = val
		}
		evs = append(evs, ev{EvStable, key, map[string]any{"scope": kind, "subject": val}})
	}
	m.cur = next
	m.mu.Unlock()

	sort.SliceStable(evs, func(i, j int) bool { return evs[i].key < evs[j].key })
	for _, e := range evs {
		m.emit(e.typ, e.key, e.data)
	}
	if len(added) > 0 && m.OnChange != nil {
		m.OnChange(added)
	}
	return nil
}

// Adapters returns currently present adapters sorted by key.
func (m *Monitor) Adapters() []Adapter {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Adapter, 0, len(m.cur))
	for _, a := range m.cur {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Identity.Key < out[j].Identity.Key })
	return out
}

// Resolve maps an adapter key to its current device node. The cached node
// is re-verified against sysfs so that a node name reused by a different
// adapter (unplug A, plug B, before the next scan) is never returned for A.
func (m *Monitor) Resolve(key string) (string, contracts.AdapterIdentity, bool) {
	m.mu.Lock()
	a, ok := m.cur[key]
	m.mu.Unlock()
	if !ok || !m.Scanner.Verify(a) {
		return "", contracts.AdapterIdentity{}, false
	}
	return a.DevNode, a.Identity, true
}

// PortInfos lists present adapters as closed PortInfos.
func (m *Monitor) PortInfos() []contracts.PortInfo {
	as := m.Adapters()
	out := make([]contracts.PortInfo, 0, len(as))
	for _, a := range as {
		out = append(out, contracts.PortInfo{Key: a.Identity.Key, Identity: a.Identity, DevNode: a.DevNode,
			Present: true, Settings: contracts.DefaultSerialSettings()})
	}
	return out
}

// Topology returns the annotated USB tree.
func (m *Monitor) Topology() contracts.USBNode {
	m.mu.Lock()
	m.init()
	m.mu.Unlock()
	return m.Scanner.Topology(TopologyOptions{
		Adapters: m.Adapters(), UnstablePort: m.Instability.UnstablePort, UnstableKey: m.Instability.UnstableAdapter,
	})
}

// Run scans immediately, then on (debounced) uevents and every Rescan.
func (m *Monitor) Run(ctx context.Context) error {
	m.mu.Lock()
	m.init()
	m.mu.Unlock()
	if err := m.Scan(); err != nil {
		m.Logger.Warn("usb scan failed", "err", err)
	}
	rescan := m.Rescan
	if rescan <= 0 {
		rescan = 10 * time.Second
	}
	deb := m.Debounce
	if deb <= 0 {
		deb = 300 * time.Millisecond
	}
	src := m.Uevents
	if src == nil {
		src = netlinkUevents
	}
	uev, err := src(ctx)
	if err != nil {
		m.Logger.Warn("hotplug netlink unavailable; using periodic rescan only", "err", err, "every", rescan)
	}
	tick := time.NewTicker(rescan)
	defer tick.Stop()
	debounce := time.NewTimer(time.Hour)
	debounce.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case _, ok := <-uev:
			if !ok {
				uev = nil
				continue
			}
			debounce.Reset(deb)
		case <-debounce.C:
			if err := m.Scan(); err != nil {
				m.Logger.Warn("usb scan failed", "err", err)
			}
		case <-tick.C:
			if err := m.Scan(); err != nil {
				m.Logger.Warn("usb scan failed", "err", err)
			}
		}
	}
}

// parseUevent parses a kernel uevent datagram ("action@devpath\0K=V\0...").
func parseUevent(b []byte) map[string]string {
	out := map[string]string{}
	for i, f := range bytes.Split(b, []byte{0}) {
		if len(f) == 0 {
			continue
		}
		k, v, ok := strings.Cut(string(f), "=")
		if !ok {
			if i == 0 {
				out["HEADER"] = string(f)
			}
			continue
		}
		out[k] = v
	}
	return out
}

// relevantUevent reports whether a uevent may change the serial inventory.
func relevantUevent(kv map[string]string) bool {
	switch kv["SUBSYSTEM"] {
	case "tty", "usb", "usb-serial":
		return true
	}
	return false
}

type syncSet struct {
	mu sync.Mutex
	m  map[string]bool
}

func (s *syncSet) add(k string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]bool{}
	}
	if s.m[k] {
		return false
	}
	s.m[k] = true
	return true
}

func (s *syncSet) remove(k string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, k)
}
