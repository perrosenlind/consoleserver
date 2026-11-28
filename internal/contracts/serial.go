package contracts

import "time"

// Parity, FlowControl and SerialSettings describe physical port configuration (§7).
type Parity string

const (
	ParityNone  Parity = "none"
	ParityOdd   Parity = "odd"
	ParityEven  Parity = "even"
	ParityMark  Parity = "mark"
	ParitySpace Parity = "space"
)

type FlowControl string

const (
	FlowNone    FlowControl = "none"
	FlowRTSCTS  FlowControl = "rtscts"
	FlowXONXOFF FlowControl = "xonxoff"
	FlowDTRDSR  FlowControl = "dtrdsr"
)

type SerialSettings struct {
	Baud     int         `json:"baud"`
	DataBits int         `json:"data_bits"` // 5..8
	Parity   Parity      `json:"parity"`
	StopBits float64     `json:"stop_bits"` // 1, 1.5, 2
	Flow     FlowControl `json:"flow"`
}

func DefaultSerialSettings() SerialSettings {
	return SerialSettings{Baud: 9600, DataBits: 8, Parity: ParityNone, StopBits: 1, Flow: FlowNone}
}

// ModemLines are the controllable/observable modem control lines.
type ModemLines struct {
	DTR bool `json:"dtr"`
	RTS bool `json:"rts"`
	CTS bool `json:"cts,omitempty"` // read-only
	DSR bool `json:"dsr,omitempty"` // read-only
	DCD bool `json:"dcd,omitempty"` // read-only
	RI  bool `json:"ri,omitempty"`  // read-only
}

// AdapterIdentity is the persistent hardware identity of a serial adapter (§5).
// Key is derived deterministically from the strongest available attributes:
//   - "usb-serial:<vid>:<pid>:<serial>[:<interface>]" when a USB serial number exists
//   - "usb-path:<vid>:<pid>:<physical path>[:<interface>]" otherwise
//   - "platform:<devpath>" for non-USB UARTs
type AdapterIdentity struct {
	Key          string `json:"key"`
	VendorID     string `json:"vendor_id,omitempty"`  // hex, e.g. "0403"
	ProductID    string `json:"product_id,omitempty"` // hex, e.g. "6001"
	SerialNumber string `json:"serial_number,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	Product      string `json:"product,omitempty"`
	Interface    int    `json:"interface"`          // USB interface number for multi-port chips
	USBPath      string `json:"usb_path,omitempty"` // e.g. "1-1.4" (bus-port.port)
	Driver       string `json:"driver,omitempty"`   // ftdi_sio, cp210x, pl2303, cdc_acm, ...
}

// AdapterState is the live presence of an adapter.
type AdapterState string

const (
	AdapterPresent AdapterState = "present"
	AdapterAbsent  AdapterState = "absent"
)

// Adapter is the configured, persistent adapter record.
type Adapter struct {
	ID             string          `json:"id"`   // stable ULID
	Name           string          `json:"name"` // permanent adapter name e.g. "CONSOLE-07"
	Identity       AdapterIdentity `json:"identity"`
	Configured     bool            `json:"configured"` // false = newly discovered (§5)
	State          AdapterState    `json:"state"`
	DevNode        string          `json:"dev_node,omitempty"` // current /dev path, NOT identity
	Settings       SerialSettings  `json:"settings"`
	BackgroundLog  bool            `json:"background_logging"`  // default false (§16)
	DeviceID       string          `json:"device_id,omitempty"` // connected device (§5)
	FirstSeen      time.Time       `json:"first_seen"`
	LastSeen       time.Time       `json:"last_seen"`
	ReconnectCount int             `json:"reconnect_count"`
}

// Device is the equipment currently connected to an adapter or reachable via SSH/Telnet.
type Device struct {
	ID   string `json:"id"`
	Name string `json:"name"` // e.g. "FGT-LAB-A"
	// NameSource is NameSourceAuto while the name was derived from the
	// fingerprinted hostname (and follows it), NameSourceUser once a user
	// chose it. Empty on input means "unchanged" (create: user).
	NameSource string            `json:"name_source,omitempty"`
	Groups     []string          `json:"groups,omitempty"`
	Inventory  DeviceInventory   `json:"inventory"`
	Labels     map[string]string `json:"labels,omitempty"`
}

// Device.NameSource values.
const (
	NameSourceAuto = "auto"
	NameSourceUser = "user"
)

// InventoryField holds a fingerprinted value with manual override/lock (§22).
type InventoryField struct {
	Value  string `json:"value,omitempty"`
	Source string `json:"source,omitempty"` // "fingerprint", "manual"
	Locked bool   `json:"locked,omitempty"` // locked = fingerprinting must not overwrite
}

type DeviceInventory struct {
	Vendor   InventoryField `json:"vendor"`
	Platform InventoryField `json:"platform"`
	Hostname InventoryField `json:"hostname"`
	Model    InventoryField `json:"model"`
	Serial   InventoryField `json:"serial"`
	Version  InventoryField `json:"version"`
	HARole   InventoryField `json:"ha_role"`
}

// USBNode is one node of the physical USB topology tree (§6).
type USBNode struct {
	Kind         string    `json:"kind"` // "root", "hub", "port", "device"
	Path         string    `json:"path"` // sysfs-style "1-1.4"
	Bus          int       `json:"bus"`
	Port         int       `json:"port,omitempty"`
	VendorID     string    `json:"vendor_id,omitempty"`
	ProductID    string    `json:"product_id,omitempty"`
	Product      string    `json:"product,omitempty"`
	Manufacturer string    `json:"manufacturer,omitempty"`
	Serial       string    `json:"serial,omitempty"`
	Speed        string    `json:"speed,omitempty"`
	AdapterKey   string    `json:"adapter_key,omitempty"` // set when this node is a serial adapter
	Children     []USBNode `json:"children,omitempty"`
	Unstable     bool      `json:"unstable,omitempty"`     // repeated reconnects detected
	Identifiable bool      `json:"identifiable,omitempty"` // supports Identify (per-port power / LED)
}
