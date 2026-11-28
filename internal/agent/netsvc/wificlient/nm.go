package wificlient

import (
	"context"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
)

// Bounds on parsed nmcli output.
const (
	maxConnections = 256
	maxScan        = 256
	maxShowLines   = 512
)

// nm runs nmcli through the Runner. Every invocation is
// `env LC_ALL=C nmcli ...` so that state words are untranslated, and uses
// terse output with escaping (`-t -e yes`) where output is parsed.
type nm struct {
	r sys.Runner
}

func (n nm) run(ctx context.Context, args ...string) (string, error) {
	res, err := n.r.Run(ctx, sys.Cmd{Name: "env", Args: append([]string{"LC_ALL=C", "nmcli"}, args...)})
	if err != nil {
		return "", err
	}
	return string(res.Stdout), nil
}

// connRow is one line of `nmcli connection show`.
type connRow struct {
	Name, UUID, Type, Device, Filename string
	Active, Autoconnect                bool
	Priority                           int
}

const connFields = "NAME,UUID,TYPE,DEVICE,ACTIVE,AUTOCONNECT,AUTOCONNECT-PRIORITY,FILENAME"

func (n nm) connections(ctx context.Context) ([]connRow, error) {
	out, err := n.run(ctx, "-t", "-e", "yes", "-f", connFields, "connection", "show")
	if err != nil {
		return nil, err
	}
	return parseConnections(out), nil
}

func parseConnections(out string) []connRow {
	var rows []connRow
	for _, l := range lines(out, maxConnections) {
		f := splitTerse(l)
		if len(f) < 8 {
			continue
		}
		p, _ := strconv.Atoi(f[6])
		rows = append(rows, connRow{Name: f[0], UUID: f[1], Type: f[2], Device: f[3], Active: f[4] == "yes",
			Autoconnect: f[5] == "yes", Priority: p, Filename: f[7]})
	}
	return rows
}

func isWifiType(t string) bool { return t == "802-11-wireless" || t == "wifi" }

const showFields = "connection,802-11-wireless,802-11-wireless-security,ipv4,ipv6"

func (n nm) show(ctx context.Context, uuid string) (map[string][]string, error) {
	out, err := n.run(ctx, "-t", "-e", "yes", "-f", showFields, "connection", "show", "uuid", uuid)
	if err != nil {
		return nil, err
	}
	return parseKV(out, maxShowLines), nil
}

// secret reads the stored PSK of a connection. The secret travels on
// nmcli's stdout only; it is never part of any argv.
func (n nm) secret(ctx context.Context, uuid string) (string, error) {
	out, err := n.run(ctx, "-s", "-t", "-e", "yes", "-f", "802-11-wireless-security.psk", "connection", "show", "uuid", uuid)
	if err != nil {
		return "", err
	}
	v := first(parseKV(out, 8), "802-11-wireless-security.psk")
	if nmEmpty(v) {
		return "", nil
	}
	return v, nil
}

// devRow is one line of `nmcli device status`.
type devRow struct{ Device, Type, State, Connection string }

func (n nm) devices(ctx context.Context) ([]devRow, error) {
	out, err := n.run(ctx, "-t", "-e", "yes", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status")
	if err != nil {
		return nil, err
	}
	var rows []devRow
	for _, l := range lines(out, 64) {
		f := splitTerse(l)
		if len(f) < 4 {
			continue
		}
		rows = append(rows, devRow{Device: f[0], Type: f[1], State: f[2], Connection: f[3]})
	}
	return rows, nil
}

func (n nm) deviceShow(ctx context.Context, dev string) (map[string][]string, error) {
	out, err := n.run(ctx, "-t", "-e", "yes", "-f", "GENERAL.DEVICE,GENERAL.STATE,GENERAL.CONNECTION,IP4.ADDRESS,IP4.GATEWAY,IP4.DNS", "device", "show", dev)
	if err != nil {
		return nil, err
	}
	return parseKV(out, 64), nil
}

// parseState parses "100 (connected)" into (100, "connected").
func parseState(v string) (int, string) {
	num, word, _ := strings.Cut(v, " ")
	n, err := strconv.Atoi(num)
	if err != nil {
		return 0, v
	}
	return n, strings.Trim(word, "()")
}

// NM device state codes (NMDeviceState).
const (
	nmStateUnmanaged    = 10
	nmStateUnavailable  = 20
	nmStateDisconnected = 30
	nmStateActivated    = 100
)

const scanFields = "IN-USE,BSSID,SSID,CHAN,FREQ,RATE,SIGNAL,SECURITY"

func (n nm) scan(ctx context.Context, dev, rescan string) ([]ScanResult, error) {
	args := []string{"-t", "-e", "yes", "-f", scanFields, "device", "wifi", "list"}
	if dev != "" {
		args = append(args, "ifname", dev)
	}
	args = append(args, "--rescan", rescan)
	out, err := n.run(ctx, args...)
	if err != nil {
		return nil, err
	}
	return parseScan(out, dev), nil
}

func leadingInt(s string) int {
	s = strings.TrimSpace(s)
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	n, _ := strconv.Atoi(s[:i])
	return n
}

func parseScan(out, dev string) []ScanResult {
	var res []ScanResult
	for _, l := range lines(out, maxScan) {
		f := splitTerse(l)
		if len(f) < 8 {
			continue
		}
		sec := strings.TrimSpace(f[7])
		if nmEmpty(sec) {
			sec = "none"
		}
		res = append(res, ScanResult{
			InUse: strings.TrimSpace(f[0]) == "*", BSSID: f[1], SSID: f[2], Channel: leadingInt(f[3]),
			FreqMHz: leadingInt(f[4]), RateMbps: leadingInt(f[5]), Signal: leadingInt(f[6]), Security: sec, Interface: dev,
		})
	}
	return res
}

func (n nm) load(ctx context.Context, file string) error {
	_, err := n.run(ctx, "connection", "load", file)
	return err
}

func (n nm) up(ctx context.Context, uuid, dev string) error {
	args := []string{"--wait", "45", "connection", "up", "uuid", uuid}
	if dev != "" {
		args = append(args, "ifname", dev)
	}
	_, err := n.run(ctx, args...)
	return err
}

func (n nm) down(ctx context.Context, uuid string) error {
	_, err := n.run(ctx, "--wait", "15", "connection", "down", "uuid", uuid)
	return err
}

func (n nm) delete(ctx context.Context, uuid string) error {
	_, err := n.run(ctx, "connection", "delete", "uuid", uuid)
	return err
}

func (n nm) disconnectDevice(ctx context.Context, dev string) error {
	_, err := n.run(ctx, "device", "disconnect", dev)
	return err
}

func (n nm) setAutoconnect(ctx context.Context, uuid string, on bool) error {
	v := "no"
	if on {
		v = "yes"
	}
	_, err := n.run(ctx, "connection", "modify", "uuid", uuid, "connection.autoconnect", v)
	return err
}

func (n nm) setManaged(ctx context.Context, dev string, on bool) error {
	v := "no"
	if on {
		v = "yes"
	}
	_, err := n.run(ctx, "device", "set", dev, "managed", v)
	return err
}

// storageOf classifies where NM keeps a connection from its FILENAME.
func storageOf(filename, id, keyfileDir, uuid string) Storage {
	base := path.Base(filename)
	switch {
	case filename != "" && filename == path.Join(keyfileDir, csdFileName(uuid)):
		return StorageCSD
	case strings.HasPrefix(base, "netplan-") || strings.HasPrefix(filename, "/etc/netplan/") ||
		strings.HasPrefix(filename, "/run/netplan/") || strings.HasPrefix(id, "netplan-"):
		return StorageNetplan
	case strings.HasSuffix(base, ".nmconnection"):
		return StorageKeyfile
	}
	return StorageOther
}

func csdFileName(uuid string) string { return "csd-" + uuid + ".nmconnection" }

// profileFromShow builds a Profile from `connection show` output. ok is
// false for non-infrastructure (AP / ad-hoc / mesh) Wi-Fi connections.
func profileFromShow(row connRow, m map[string][]string) (Profile, bool) {
	mode := first(m, "802-11-wireless.mode")
	if mode != "" && mode != "infrastructure" && mode != "--" {
		return Profile{}, false
	}
	p := Profile{
		ID: row.UUID, Name: row.Name, ConnectionID: row.Name, Filename: row.Filename,
		SSID:                first(m, "802-11-wireless.ssid"),
		Hidden:              first(m, "802-11-wireless.hidden") == "yes",
		Autoconnect:         first(m, "connection.autoconnect") != "no",
		Interface:           first(m, "connection.interface-name"),
		Active:              row.Active,
		ActiveDevice:        row.Device,
		Metered:             first(m, "connection.metered"),
		MACRandomization:    first(m, "802-11-wireless.cloned-mac-address"),
		AutoconnectPriority: row.Priority,
	}
	if nmEmpty(p.Interface) {
		p.Interface = ""
	}
	if p.ActiveDevice == "--" {
		p.ActiveDevice = ""
	}
	if v := first(m, "connection.autoconnect-priority"); v != "" {
		p.AutoconnectPriority, _ = strconv.Atoi(v)
	}
	p.AutoconnectRetries = -1
	if v := first(m, "connection.autoconnect-retries"); v != "" {
		p.AutoconnectRetries = leadingSignedInt(v)
	}
	switch p.Metered {
	case "yes", "no":
	default:
		p.Metered = "unknown"
	}
	switch p.MACRandomization {
	case "permanent", "random", "stable", "preserve":
	default:
		p.MACRandomization = "default"
	}
	switch km := first(m, "802-11-wireless-security.key-mgmt"); km {
	case "", "--", "none":
		p.Security = SecNone
		if km == "none" {
			p.Security = SecOther // static WEP
		}
	case "wpa-psk":
		p.Security = SecWPA2
	case "sae":
		p.Security = SecWPA3
	case "wpa-eap", "wpa-eap-suite-b-192", "ieee8021x":
		p.Security = SecEnterprise
	default:
		p.Security = SecOther
	}
	if p.Security == SecWPA2 || p.Security == SecWPA3 {
		// Without --show-secrets NM does not return the PSK. A system-owned
		// secret (psk-flags 0) is stored with the profile.
		p.HasPassphrase = strings.HasPrefix(first(m, "802-11-wireless-security.psk-flags"), "0") ||
			first(m, "802-11-wireless-security.psk-flags") == ""
	}
	p.IPv4.Method = first(m, "ipv4.method")
	if as := splitList(first(m, "ipv4.addresses")); len(as) > 0 {
		p.IPv4.Address, _ = netip.ParsePrefix(as[0])
	}
	p.IPv4.Gateway, _ = netip.ParseAddr(first(m, "ipv4.gateway"))
	for _, d := range splitList(first(m, "ipv4.dns")) {
		if a, err := netip.ParseAddr(d); err == nil {
			p.IPv4.DNS = append(p.IPv4.DNS, a)
		}
	}
	p.IPv6.Method = first(m, "ipv6.method")
	return p, true
}

func leadingSignedInt(s string) int {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "-") {
		return -leadingInt(s[1:])
	}
	return leadingInt(s)
}

// waitConnected polls the device until NM reports it activated or the
// deadline passes.
func (n nm) waitConnected(ctx context.Context, clock sys.Clock, dev string, d time.Duration) bool {
	deadline := clock.Now().Add(d)
	for {
		if m, err := n.deviceShow(ctx, dev); err == nil {
			if c, _ := parseState(first(m, "GENERAL.STATE")); c == nmStateActivated {
				return true
			}
		}
		if !clock.Now().Before(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-clock.After(2 * time.Second):
		}
	}
}
