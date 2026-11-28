package wificlient

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Security is the key management of a client profile.
type Security string

const (
	SecNone       Security = "none"
	SecWPA2       Security = "wpa2-psk"
	SecWPA3       Security = "wpa3-sae"
	SecEnterprise Security = "wpa2-enterprise" // listed read-only, never created
	SecOther      Security = "other"           // WEP, OWE, ... (read-only)
)

// Storage says where NetworkManager keeps a profile.
type Storage string

const (
	StorageCSD     Storage = "csd-keyfile" // csd-authored keyfile (editable)
	StorageNetplan Storage = "netplan"     // netplan generated (/run/NetworkManager/system-connections/netplan-*) or NM's /etc/netplan/90-NM-*.yaml
	StorageKeyfile Storage = "keyfile"     // other NM keyfile
	StorageOther   Storage = "other"       // ifupdown, in-memory, unknown
)

// IPv4 is the IPv4 configuration of a profile.
type IPv4 struct {
	Method  string       `json:"method"` // auto | manual
	Address netip.Prefix `json:"address,omitzero"`
	Gateway netip.Addr   `json:"gateway,omitzero"`
	DNS     []netip.Addr `json:"dns,omitempty"`
}

// IPv6 is the IPv6 configuration of a profile.
type IPv6 struct {
	Method string `json:"method"` // auto | dhcp | link-local | ignore | disabled
}

// Profile is the read view of one saved Wi-Fi client connection. It never
// carries the passphrase.
type Profile struct {
	ID                  string   `json:"id"` // NetworkManager connection UUID
	Name                string   `json:"name"`
	ConnectionID        string   `json:"connection_id"`
	Managed             bool     `json:"managed"` // csd-managed (editable)
	Storage             Storage  `json:"storage"`
	Filename            string   `json:"filename,omitempty"`
	SSID                string   `json:"ssid"`               // display form (escaped when not valid UTF-8)
	SSIDHex             string   `json:"ssid_hex,omitempty"` // exact bytes, only when SSID is escaped
	Hidden              bool     `json:"hidden"`
	Security            Security `json:"security"`
	HasPassphrase       bool     `json:"has_passphrase"`
	Autoconnect         bool     `json:"autoconnect"`
	AutoconnectPriority int      `json:"autoconnect_priority"`
	AutoconnectRetries  int      `json:"autoconnect_retries"`
	Interface           string   `json:"interface,omitempty"` // empty = any Wi-Fi device
	IPv4                IPv4     `json:"ipv4"`
	IPv6                IPv6     `json:"ipv6"`
	Metered             string   `json:"metered"`           // unknown | yes | no
	MACRandomization    string   `json:"mac_randomization"` // default | permanent | random | stable | preserve
	Active              bool     `json:"active"`
	ActiveDevice        string   `json:"active_device,omitempty"`
	IsManagement        bool     `json:"is_management"`
}

// ProfileRequest creates or replaces a csd-managed client profile. The
// passphrase is write-only: omitted on update means "keep".
type ProfileRequest struct {
	Name             string   `json:"name"`
	SSID             string   `json:"ssid"`
	SSIDHex          string   `json:"ssid_hex,omitempty"` // exact SSID bytes (hex); overrides ssid, for non-UTF-8 SSIDs from a scan
	Hidden           bool     `json:"hidden,omitempty"`
	Security         Security `json:"security"`
	Passphrase       Secret   `json:"passphrase,omitempty"`
	Autoconnect      *bool    `json:"autoconnect,omitempty"` // default true
	Priority         *int     `json:"priority,omitempty"`    // default: keep / lowest
	Interface        string   `json:"interface,omitempty"`
	IPv4             IPv4     `json:"ipv4"`
	IPv6             IPv6     `json:"ipv6"`
	Metered          string   `json:"metered,omitempty"`
	MACRandomization string   `json:"mac_randomization,omitempty"`
	// Connect activates the profile right away (guarded on management).
	Connect     bool               `json:"connect,omitempty"`
	RevertAfter contracts.Duration `json:"revert_after,omitempty"`
}

// Secret is a passphrase that redacts itself when formatted or marshalled.
type Secret string

func (Secret) String() string               { return "[redacted]" }
func (Secret) GoString() string             { return "[redacted]" }
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }

func invalid(format string, a ...any) error {
	return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf(format, a...))
}

func conflict(format string, a ...any) error {
	return contracts.Errf(contracts.ErrConflict, fmt.Sprintf(format, a...))
}

func unavailable(format string, a ...any) error {
	return contracts.Errf(contracts.ErrUnavailable, fmt.Sprintf(format, a...))
}

func notFound(format string, a ...any) error {
	return contracts.Errf(contracts.ErrNotFound, fmt.Sprintf(format, a...))
}

// ValidSSID checks an SSID: 1..32 bytes of UTF-8 without control characters.
func ValidSSID(s string) error {
	if len(s) == 0 || len(s) > 32 || !utf8.ValidString(s) {
		return invalid("ssid must be 1..32 bytes of UTF-8")
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return invalid("ssid must not contain control characters")
		}
	}
	return nil
}

// ValidatePassphrase checks a passphrase for sec: WPA2-PSK needs 8..63
// printable ASCII or 64 hex digits, WPA3-SAE 8..128 printable ASCII.
func ValidatePassphrase(sec Security, p string) error {
	max := 63
	if sec == SecWPA3 {
		max = 128
	}
	if sec == SecWPA2 && len(p) == 64 && isHex(p) {
		return nil
	}
	if len(p) < 8 || len(p) > max {
		return invalid("passphrase must be 8..%d characters", max)
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] > 0x7e {
			return invalid("passphrase must be printable ASCII")
		}
	}
	return nil
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func validName(s string) error {
	if len(s) == 0 || len(s) > 64 || !utf8.ValidString(s) {
		return invalid("name must be 1..64 bytes of UTF-8")
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return invalid("name must not contain control characters")
		}
	}
	if strings.TrimSpace(s) != s {
		return invalid("name must not start or end with whitespace")
	}
	return nil
}

// normalize validates r (except the passphrase) and fills defaults.
func (r *ProfileRequest) normalize() error {
	if r.SSIDHex != "" {
		raw, err := decodeSSIDHex(r.SSIDHex)
		if err != nil {
			return err
		}
		if raw == "" {
			return invalid("ssid must be 1..32 bytes")
		}
		r.SSID = raw
		if r.Name == "" {
			r.Name, _ = displaySSID(raw)
		}
	} else if err := ValidSSID(r.SSID); err != nil {
		return err
	}
	if r.Name == "" {
		r.Name = r.SSID
	}
	if err := validName(r.Name); err != nil {
		return err
	}
	if r.Security == "" {
		r.Security = SecWPA2
	}
	switch r.Security {
	case SecNone, SecWPA2, SecWPA3:
	case SecEnterprise:
		return invalid("wpa2-enterprise profiles can be listed but not created or edited by csd")
	default:
		return invalid("security must be none, wpa2-psk or wpa3-sae")
	}
	if r.Interface != "" && !sys.ValidIfaceName(r.Interface) {
		return invalid("invalid interface %q", r.Interface)
	}
	if r.Priority != nil && (*r.Priority < -999 || *r.Priority > 999) {
		return invalid("priority must be -999..999")
	}
	switch r.IPv4.Method {
	case "":
		r.IPv4.Method = "auto"
		fallthrough
	case "auto":
		if r.IPv4.Address.IsValid() || r.IPv4.Gateway.IsValid() {
			return invalid("ipv4.address/gateway require ipv4.method manual")
		}
	case "manual":
		a := r.IPv4.Address
		if !a.IsValid() || !a.Addr().Is4() || a.Bits() < 1 || a.Bits() > 32 {
			return invalid("ipv4.address must be an IPv4 prefix such as 192.0.2.5/24")
		}
		if r.IPv4.Gateway.IsValid() && (!r.IPv4.Gateway.Is4() || !a.Masked().Contains(r.IPv4.Gateway)) {
			return invalid("ipv4.gateway must be an IPv4 address inside %s", a.Masked())
		}
	default:
		return invalid("ipv4.method must be auto or manual")
	}
	if len(r.IPv4.DNS) > 4 {
		return invalid("at most 4 ipv4.dns servers")
	}
	for _, d := range r.IPv4.DNS {
		if !d.Is4() {
			return invalid("ipv4.dns entries must be IPv4 addresses")
		}
	}
	switch r.IPv6.Method {
	case "":
		r.IPv6.Method = "auto"
	case "auto", "dhcp", "link-local", "ignore", "disabled":
	default:
		return invalid("ipv6.method must be auto, dhcp, link-local, ignore or disabled")
	}
	switch r.Metered {
	case "":
		r.Metered = "unknown"
	case "unknown", "yes", "no":
	default:
		return invalid("metered must be unknown, yes or no")
	}
	switch r.MACRandomization {
	case "":
		r.MACRandomization = "default"
	case "default", "permanent", "random", "stable", "preserve":
	default:
		return invalid("mac_randomization must be default, permanent, random, stable or preserve")
	}
	return nil
}

// autoconnect returns the effective autoconnect flag.
func (r ProfileRequest) autoconnect() bool { return r.Autoconnect == nil || *r.Autoconnect }

// ScanResult is one BSS seen by a scan.
type ScanResult struct {
	InUse     bool   `json:"in_use"`
	SSID      string `json:"ssid"`               // empty for hidden networks; escaped when not valid UTF-8
	SSIDHex   string `json:"ssid_hex,omitempty"` // exact bytes, only when SSID is escaped
	BSSID     string `json:"bssid"`
	Channel   int    `json:"channel"`
	FreqMHz   int    `json:"freq_mhz"`
	RateMbps  int    `json:"rate_mbps"`
	Signal    int    `json:"signal"` // 0..100
	Security  string `json:"security"`
	Interface string `json:"interface"`
	// Known names the saved profile for this SSID, if any.
	Known string `json:"known_profile,omitempty"`
}

// DeviceStatus is the client state of one Wi-Fi device.
type DeviceStatus struct {
	Interface      string       `json:"interface"`
	State          string       `json:"state"` // connected, connecting, disconnected, unavailable, unmanaged, ...
	StateCode      int          `json:"state_code"`
	Connection     string       `json:"connection,omitempty"`
	ConnectionUUID string       `json:"connection_uuid,omitempty"`
	SSID           string       `json:"ssid,omitempty"`
	BSSID          string       `json:"bssid,omitempty"`
	Signal         int          `json:"signal,omitempty"`
	RateMbps       int          `json:"rate_mbps,omitempty"`
	Addresses      []string     `json:"addresses,omitempty"`
	Gateway        string       `json:"gateway,omitempty"`
	DNS            []string     `json:"dns,omitempty"`
	Management     bool         `json:"management"`
	ServiceAP      string       `json:"service_ap,omitempty"` // AP id running on this radio
	Transaction    *Transaction `json:"transaction,omitempty"`
}

// Status is GET /network/wifi/status.
type Status struct {
	Devices []DeviceStatus `json:"devices"`
}

// Radio is one Wi-Fi radio and its capabilities (from `iw`).
type Radio struct {
	Interface  string   `json:"interface"`
	Phy        string   `json:"phy,omitempty"`
	MAC        string   `json:"mac,omitempty"`
	Modes      []string `json:"modes,omitempty"` // supported interface modes
	SupportsAP bool     `json:"supports_ap"`
	// ConcurrentAPStation is true when a valid interface combination
	// allows AP and managed (station) interfaces at the same time.
	ConcurrentAPStation bool     `json:"concurrent_ap_station"`
	Combinations        []string `json:"combinations,omitempty"`
	Bands               []string `json:"bands,omitempty"` // 2.4GHz, 5GHz
	NMState             string   `json:"nm_state,omitempty"`
	Management          bool     `json:"management"`
	ServiceAP           string   `json:"service_ap,omitempty"`
}

// ChangeResult reports the outcome of a mutation.
type ChangeResult struct {
	Applied     bool         `json:"applied"`
	Pending     bool         `json:"pending"`
	Transaction *Transaction `json:"transaction,omitempty"`
	Profile     *Profile     `json:"profile,omitempty"`
}

// timeOrZero formats t, or returns nil when zero (JSON helper).
func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}
