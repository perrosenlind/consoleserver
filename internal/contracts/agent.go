package contracts

import "time"

// Host Agent internal API (mTLS only). Base path: /agent/v1
//
// Control (HTTPS JSON):
//   GET    /agent/v1/health                        -> Health
//   GET    /agent/v1/serial/ports                  -> []PortInfo
//   POST   /agent/v1/serial/ports/{key}/open        body PortOpenRequest -> PortInfo
//   POST   /agent/v1/serial/ports/{key}/close
//   PUT    /agent/v1/serial/ports/{key}/settings    body SerialSettings
//   PUT    /agent/v1/serial/ports/{key}/lines       body ModemLines
//   POST   /agent/v1/serial/ports/{key}/break       body {"duration":"250ms"}
//   GET    /agent/v1/usb/topology                  -> USBNode (root)
//   POST   /agent/v1/usb/identify                  body {"path":"1-1.4","duration":"10s"}
//   GET    /agent/v1/events?since=<seq>            -> long-poll []HostEvent
//   POST   /agent/v1/pty                           body PTYOpenRequest -> PortInfo (key "pty:<id>")
//   ... network, services, pcap, system endpoints: see docs/09-host-agent-api.md
//
// Streams (WebSocket over the same mTLS listener):
//   GET /agent/v1/serial/ports/{key}/stream?from_seq=N
//     server->client binary messages: AgentFrame encoding (see below)
//     client->server binary messages: raw TX bytes (applied in arrival order)
//
// Only the "broker" identity may open serial/pty endpoints. Only "app" may
// call network/services/system endpoints. See ADR-005.

// PortInfo describes a serial port or pty as seen by the agent.
type PortInfo struct {
	Key      string          `json:"key"` // AdapterIdentity.Key, or "pty:<id>"
	Identity AdapterIdentity `json:"identity"`
	DevNode  string          `json:"dev_node"`
	Present  bool            `json:"present"`
	Open     bool            `json:"open"`
	Settings SerialSettings  `json:"settings"`
	Lines    ModemLines      `json:"lines"`
	HeadSeq  uint64          `json:"head_seq"` // newest seq in agent ring
	TailSeq  uint64          `json:"tail_seq"` // oldest seq still in ring
	RXBytes  uint64          `json:"rx_bytes"`
	TXBytes  uint64          `json:"tx_bytes"`
}

type PortOpenRequest struct {
	Settings SerialSettings `json:"settings"`
	RingSize int            `json:"ring_size,omitempty"` // bytes; default 1 MiB
}

type PTYOpenRequest struct {
	Shell string   `json:"shell,omitempty"` // default login shell of the configured shell user
	User  string   `json:"user,omitempty"`  // default "csd-shell"; never root unless configured
	Cols  int      `json:"cols"`
	Rows  int      `json:"rows"`
	Env   []string `json:"env,omitempty"`
}

// AgentFrame binary encoding on the agent stream (big endian):
//
//	u8  type   (1=data rx, 2=gap, 3=port gone, 4=port back, 5=tx echo)
//	u64 seq
//	i64 ts_ns
//	u32 len
//	len bytes payload (for gap: u64 lost count)
const (
	AgentFrameRX       byte = 1
	AgentFrameGap      byte = 2
	AgentFramePortGone byte = 3
	AgentFramePortBack byte = 4
	AgentFrameTXEcho   byte = 5
)

// HostEvent is an agent-originated event (hotplug, health, instability).
type HostEvent struct {
	Seq  uint64         `json:"seq"`
	TS   time.Time      `json:"ts"`
	Type string         `json:"type"` // adapter.added, adapter.removed, usb.unstable, health.undervoltage, ...
	Key  string         `json:"key,omitempty"`
	Data map[string]any `json:"data,omitempty"`
}

// Health is a component health report.
type Health struct {
	Component string            `json:"component"`
	Status    string            `json:"status"` // ok, degraded, failing
	Version   string            `json:"version"`
	Uptime    Duration          `json:"uptime"`
	Checks    map[string]string `json:"checks,omitempty"`
}
