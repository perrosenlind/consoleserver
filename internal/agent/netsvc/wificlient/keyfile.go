package wificlient

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"
)

// keyfile is the content of a csd-authored NetworkManager keyfile
// (/etc/NetworkManager/system-connections/csd-<uuid>.nmconnection, 0600).
//
// Why keyfiles: every value, including the PSK, reaches NetworkManager via
// a root-only file that `nmcli connection load` reads. No secret is ever on
// a command line (visible in /proc/*/cmdline) and csd never calls
// `nmcli connection modify` on its own profiles, which also keeps NM's
// netplan write-back (/etc/netplan/90-NM-*.yaml) out of the picture for
// csd profiles. NM stores PSKs the same way (0600 keyfile), so this adds no
// new exposure.
type keyfile struct {
	ID          string
	UUID        string
	Interface   string
	Autoconnect bool
	Priority    int
	Metered     string // unknown | yes | no
	SSID        string
	Hidden      bool
	MAC         string // default | permanent | random | stable | preserve
	Security    Security
	PSK         string
	IPv4        IPv4
	IPv6        IPv6
}

// autoconnectRetries is always 0 (retry forever) for csd profiles so a
// roaming device never gives up on a known network.
const autoconnectRetries = 0

func kfEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		case '\r':
			b.WriteString(`\r`)
		case ' ':
			if i == 0 || i == len(s)-1 {
				b.WriteString(`\s`)
			} else {
				b.WriteByte(c)
			}
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func kfUnescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 's':
			b.WriteByte(' ')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// ssidValue renders an SSID for the keyfile. Plain strings are used when
// unambiguous; otherwise the byte-list form ("76;97;98;") that NM's
// keyfile reader also accepts.
func ssidValue(s string) string {
	plain := s != "" && s[len(s)-1] != ' ' && s[0] != ' ' && utf8.ValidString(s)
	digitsOnly := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ';' || c == '\\' || c == '#' && i == 0 {
			plain = false
		}
		if c < '0' || c > '9' {
			digitsOnly = false
		}
	}
	if plain && !digitsOnly {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteString(strconv.Itoa(int(s[i])))
		b.WriteByte(';')
	}
	return b.String()
}

func parseSSIDValue(v string) string {
	if strings.HasSuffix(v, ";") {
		parts := strings.Split(strings.TrimSuffix(v, ";"), ";")
		bs := make([]byte, 0, len(parts))
		ok := true
		for _, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 || n > 255 {
				ok = false
				break
			}
			bs = append(bs, byte(n))
		}
		if ok {
			return string(bs)
		}
	}
	return kfUnescape(v)
}

var meteredNum = map[string]string{"yes": "1", "no": "2"}

// render returns the keyfile text. It contains the PSK: only write it 0600.
func (k keyfile) render() string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("# managed by csd-agent (wificlient); edit through the csd web UI/API")
	w("[connection]")
	w("id=%s", kfEscape(k.ID))
	w("uuid=%s", k.UUID)
	w("type=wifi")
	if k.Interface != "" {
		w("interface-name=%s", k.Interface)
	}
	w("autoconnect=%t", k.Autoconnect)
	w("autoconnect-priority=%d", k.Priority)
	w("autoconnect-retries=%d", autoconnectRetries)
	if n, ok := meteredNum[k.Metered]; ok {
		w("metered=%s", n)
	}
	w("")
	w("[wifi]")
	w("mode=infrastructure")
	w("ssid=%s", ssidValue(k.SSID))
	if k.Hidden {
		w("hidden=true")
	}
	if k.MAC != "" && k.MAC != "default" {
		w("cloned-mac-address=%s", k.MAC)
	}
	switch k.Security {
	case SecWPA2:
		w("")
		w("[wifi-security]")
		w("key-mgmt=wpa-psk")
		w("psk=%s", kfEscape(k.PSK))
	case SecWPA3:
		w("")
		w("[wifi-security]")
		w("key-mgmt=sae")
		w("pmf=3")
		w("psk=%s", kfEscape(k.PSK))
	}
	w("")
	w("[ipv4]")
	w("method=%s", k.IPv4.Method)
	if k.IPv4.Method == "manual" {
		if k.IPv4.Gateway.IsValid() {
			w("address1=%s,%s", k.IPv4.Address, k.IPv4.Gateway)
		} else {
			w("address1=%s", k.IPv4.Address)
		}
	}
	if len(k.IPv4.DNS) > 0 {
		var ds []string
		for _, d := range k.IPv4.DNS {
			ds = append(ds, d.String())
		}
		w("dns=%s;", strings.Join(ds, ";"))
	}
	w("")
	w("[ipv6]")
	w("method=%s", k.IPv6.Method)
	return b.String()
}

// parseKeyfile parses a csd-authored keyfile (it is also tolerant of the
// small reformatting NM may apply).
func parseKeyfile(text string) (keyfile, error) {
	k := keyfile{Security: SecNone, Metered: "unknown", MAC: "default", Autoconnect: true}
	sec := ""
	km := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' && line[len(line)-1] == ']' {
			sec = line[1 : len(line)-1]
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		switch sec + "." + key {
		case "connection.id":
			k.ID = kfUnescape(val)
		case "connection.uuid":
			k.UUID = val
		case "connection.interface-name":
			k.Interface = val
		case "connection.autoconnect":
			k.Autoconnect = val != "false"
		case "connection.autoconnect-priority":
			k.Priority, _ = strconv.Atoi(val)
		case "connection.metered":
			switch val {
			case "1":
				k.Metered = "yes"
			case "2":
				k.Metered = "no"
			}
		case "wifi.ssid":
			k.SSID = parseSSIDValue(val)
		case "wifi.hidden":
			k.Hidden = val == "true"
		case "wifi.cloned-mac-address":
			k.MAC = val
		case "wifi-security.key-mgmt":
			km = val
		case "wifi-security.psk":
			k.PSK = kfUnescape(val)
		case "ipv4.method":
			k.IPv4.Method = val
		case "ipv4.address1":
			a, gw, _ := strings.Cut(val, ",")
			if p, err := netip.ParsePrefix(a); err == nil {
				k.IPv4.Address = p
			}
			if g, err := netip.ParseAddr(gw); err == nil {
				k.IPv4.Gateway = g
			}
		case "ipv4.dns":
			for _, d := range strings.Split(val, ";") {
				if a, err := netip.ParseAddr(strings.TrimSpace(d)); err == nil {
					k.IPv4.DNS = append(k.IPv4.DNS, a)
				}
			}
		case "ipv6.method":
			k.IPv6.Method = val
		}
	}
	switch km {
	case "":
	case "wpa-psk":
		k.Security = SecWPA2
	case "sae":
		k.Security = SecWPA3
	case "wpa-eap":
		k.Security = SecEnterprise
	default:
		k.Security = SecOther
	}
	if k.UUID == "" || k.SSID == "" {
		return k, fmt.Errorf("keyfile lacks uuid or ssid")
	}
	return k, nil
}

// request converts a keyfile back to a request (export, no passphrase).
func (k keyfile) request(name string) ProfileRequest {
	ac := k.Autoconnect
	pr := k.Priority
	return ProfileRequest{
		Name: name, SSID: k.SSID, Hidden: k.Hidden, Security: k.Security, Autoconnect: &ac, Priority: &pr,
		Interface: k.Interface, IPv4: k.IPv4, IPv6: k.IPv6, Metered: k.Metered, MACRandomization: k.MAC,
	}
}
