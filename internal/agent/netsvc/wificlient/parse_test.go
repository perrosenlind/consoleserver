package wificlient

import (
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestSplitTerse(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{`a:b:c`, []string{"a", "b", "c"}},
		{`Lab\:Net:uuid:802-11-wireless`, []string{"Lab:Net", "uuid", "802-11-wireless"}},
		{`back\\slash:x`, []string{`back\slash`, "x"}},
		{`Field AP 5G::`, []string{"Field AP 5G", "", ""}},
		{`Café-Ü\:Gäst:1`, []string{"Café-Ü:Gäst", "1"}},
		{`trailing\`, []string{`trailing\`}},
		{``, []string{""}},
	}
	for _, c := range cases {
		if got := splitTerse(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("splitTerse(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestParseKVAndHelpers(t *testing.T) {
	out := "GENERAL.STATE:100 (connected)\nIP4.ADDRESS[1]:192.0.2.5/24\nIP4.ADDRESS[2]:198.51.100.5/24\n802-11-wireless.ssid:Lab\\:Net 2\nbogus\n:novalue\n"
	m := parseKV(out, 100)
	if first(m, "802-11-wireless.ssid") != "Lab:Net 2" || len(m["IP4.ADDRESS"]) != 2 || first(m, "nope") != "" {
		t.Fatalf("%v", m)
	}
	if n, w := parseState(first(m, "GENERAL.STATE")); n != 100 || w != "connected" {
		t.Fatal(n, w)
	}
	if n, w := parseState("weird"); n != 0 || w != "weird" {
		t.Fatal(n, w)
	}
	if m := parseKV("a:1\nb:2\nc:3", 2); len(m) != 2 {
		t.Fatal(m)
	}
	if got := splitList("192.0.2.53, 198.51.100.53"); len(got) != 2 || got[1] != "198.51.100.53" {
		t.Fatal(got)
	}
	if splitList("--") != nil || !nmEmpty("") {
		t.Fatal("empty")
	}
	if leadingSignedInt("-1 (default)") != -1 || leadingSignedInt("0 (forever)") != 0 || leadingInt("54 Mbit/s") != 54 {
		t.Fatal("ints")
	}
	if l := lines("a\n\nb\r\nc\n", 2); !reflect.DeepEqual(l, []string{"a", "b"}) {
		t.Fatal(l)
	}
}

func TestParseScanFixture(t *testing.T) {
	b, err := os.ReadFile("testdata/scan.txt")
	if err != nil {
		t.Fatal(err)
	}
	res := parseScan(string(b), "wlan0")
	if len(res) != 7 {
		t.Fatalf("%d results: %+v", len(res), res)
	}
	want := ScanResult{InUse: true, SSID: "LabNet", BSSID: "02:00:00:00:00:01", Channel: 6, FreqMHz: 2437, RateMbps: 130, Signal: 82, Security: "WPA2", Interface: "wlan0"}
	if res[0] != want {
		t.Fatalf("%+v", res[0])
	}
	if res[1].SSID != "Field-AP: 5G" || res[1].BSSID != "02:00:00:00:00:02" || res[1].Channel != 36 || res[1].Security != "WPA3" {
		t.Fatalf("%+v", res[1])
	}
	if res[2].SSID != "Café Gäst ☕" || res[2].Security != "none" {
		t.Fatalf("%+v", res[2])
	}
	if res[3].SSID != "" || res[4].SSID != `Back\Slash` {
		t.Fatalf("%+v %+v", res[3], res[4])
	}
	if res[5].SSID != "Linn o Eriks Nätverk" || res[5].SSIDHex != "" {
		t.Fatalf("UTF-8 SSID must round-trip: %+v", res[5])
	}
	// Invalid UTF-8: escaped for display, exact bytes preserved in ssid_hex.
	if res[6].SSID != `Caf\xe9 Wi\xfei` || res[6].SSIDHex != "436166e9205769fe69" || res[6].rawSSID() != "Caf\xe9 Wi\xfei" {
		t.Fatalf("%+v", res[6])
	}
}

func TestParseScanPlainTextFallback(t *testing.T) {
	// An nmcli without SSID-HEX would answer with the text; keep it usable.
	res := parseScan(" :02\\:00\\:00\\:00\\:00\\:09:Plain Net:1:2412 MHz:54 Mbit/s:50:WPA2\n", "wlan0")
	if len(res) != 1 || res[0].SSID != "Plain Net" {
		t.Fatalf("%+v", res)
	}
}

func TestDisplaySSID(t *testing.T) {
	cases := []struct{ raw, disp, hex string }{
		{"Linn o Eriks Nätverk", "Linn o Eriks Nätverk", ""},
		{"a b:c", "a b:c", ""},
		{"", "", ""},
		{"\xff\xfe", `\xff\xfe`, "fffe"},
		{"tab\there", `tab\x09here`, "7461620968657265"},
		{"ok\xc3", `ok\xc3`, "6f6bc3"},
	}
	for _, c := range cases {
		d, h := displaySSID(c.raw)
		if d != c.disp || h != c.hex {
			t.Errorf("displaySSID(%q) = %q, %q; want %q, %q", c.raw, d, h, c.disp, c.hex)
		}
		if got := rawSSID(d, h); got != c.raw {
			t.Errorf("rawSSID round trip %q -> %q", c.raw, got)
		}
	}
	if rawSSID("x", "zz") != "x" {
		t.Error("bad hex must fall back to the display form")
	}
	if _, err := decodeSSIDHex(strings.Repeat("aa", 33)); err == nil {
		t.Error("33 bytes accepted")
	}
	if _, err := decodeSSIDHex("zz"); err == nil {
		t.Error("non-hex accepted")
	}
}

func TestParseIWFixtures(t *testing.T) {
	b, _ := os.ReadFile("testdata/iw-list-bcm43430.txt")
	phys := parseIWList(string(b))
	p := phys["phy0"]
	if p == nil || p.Concurrent || !reflect.DeepEqual(p.Bands, []string{"2.4GHz"}) || len(p.Combinations) != 1 {
		t.Fatalf("%+v", p)
	}
	if !strings.Contains(strings.Join(p.Modes, ","), "AP") {
		t.Fatal(p.Modes)
	}
	b, _ = os.ReadFile("testdata/iw-list-concurrent.txt")
	p = parseIWList(string(b))["phy1"]
	if p == nil || !p.Concurrent || len(p.Combinations) != 2 || !reflect.DeepEqual(p.Bands, []string{"2.4GHz", "5GHz"}) {
		t.Fatalf("%+v", p)
	}
	b, _ = os.ReadFile("testdata/iw-dev.txt")
	devs := parseIWDev(string(b))
	if len(devs) != 1 || devs[0] != (iwDevEntry{Phy: "phy0", Interface: "wlan0", MAC: "02:00:00:00:00:aa", Type: "managed"}) {
		t.Fatalf("%+v", devs)
	}
}

func TestComboConcurrent(t *testing.T) {
	cases := map[string]bool{
		"#{ managed } <= 1, #{ AP } <= 1, total <= 2, #channels <= 1": true,
		"#{ managed, AP } <= 2, total <= 2":                           true,
		"#{ managed, AP } <= 1, total <= 2":                           false,
		"#{ managed } <= 1, #{ P2P-device } <= 1, total <= 3":         false,
		"#{ managed } <= 1, #{ AP } <= 1, total <= 1":                 false,
	}
	for c, want := range cases {
		if comboConcurrent(c) != want {
			t.Errorf("%q: want %v", c, want)
		}
	}
}

func TestKeyfileGoldenAndRoundTrip(t *testing.T) {
	ac := true
	_ = ac
	k := keyfile{ID: "csd-LabNet", UUID: "aaaaaaaa-0000-4000-8000-000000000001", Interface: "wlan0", Autoconnect: true, Priority: 700,
		Metered: "no", SSID: "LabNet", Hidden: true, MAC: "stable", Security: SecWPA2, PSK: `lab pass\word`,
		IPv4: IPv4{Method: "manual", Address: netip.MustParsePrefix("192.0.2.5/24"), Gateway: netip.MustParseAddr("192.0.2.1"),
			DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("198.51.100.53")}},
		IPv6: IPv6{Method: "ignore"}}
	got := k.render()
	want, err := os.ReadFile("testdata/labnet.nmconnection")
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("keyfile mismatch:\n%s\n--- want ---\n%s", got, want)
	}
	back, err := parseKeyfile(got)
	if err != nil || !reflect.DeepEqual(back, k) {
		t.Fatalf("roundtrip: %+v %v", back, err)
	}
	for _, ssid := range []string{"Lab;Net", "1234", " lead", "trail ", "Café Gäst ☕", `a\b`, "#hash", "Field-AP: 5G"} {
		k2 := keyfile{ID: " spaced id", UUID: "u", SSID: ssid, Security: SecWPA3, PSK: "  twelvechars ", Metered: "yes", MAC: "default",
			IPv4: IPv4{Method: "auto"}, IPv6: IPv6{Method: "auto"}, Autoconnect: false, Priority: -5}
		back, err := parseKeyfile(k2.render())
		if err != nil || !reflect.DeepEqual(back, k2) {
			t.Errorf("ssid %q roundtrip: %+v %v", ssid, back, err)
		}
	}
	if !strings.Contains(keyfile{SSID: "Lab;Net"}.render(), "ssid=76;97;98;59;78;101;116;\n") {
		t.Fatal("byte list form")
	}
	open := keyfile{UUID: "u", SSID: "Open", Security: SecNone, IPv4: IPv4{Method: "manual", Address: netip.MustParsePrefix("192.0.2.9/24")}, IPv6: IPv6{Method: "auto"}}
	r := open.render()
	if strings.Contains(r, "wifi-security") || !strings.Contains(r, "address1=192.0.2.9/24\n") {
		t.Fatal(r)
	}
	if _, err := parseKeyfile("[connection]\nid=x\n"); err == nil {
		t.Fatal("want error for missing uuid")
	}
	eap, _ := parseKeyfile("[connection]\nuuid=u\n[wifi]\nssid=X\n[wifi-security]\nkey-mgmt=wpa-eap\n")
	other, _ := parseKeyfile("[connection]\nuuid=u\n[wifi]\nssid=X\n[wifi-security]\nkey-mgmt=owe\n")
	if eap.Security != SecEnterprise || other.Security != SecOther {
		t.Fatal(eap.Security, other.Security)
	}
	if parseSSIDValue("300;") != "300;" {
		t.Fatal("invalid byte list must fall back to string")
	}
}

func TestStorageOf(t *testing.T) {
	d := DefaultKeyfileDir
	cases := []struct {
		file, id string
		want     Storage
	}{
		{d + "/csd-u1.nmconnection", "csd-x", StorageCSD},
		{"/run/NetworkManager/system-connections/netplan-wlan0-LabNet.nmconnection", "netplan-wlan0-LabNet", StorageNetplan},
		{"/etc/netplan/90-NM-1234.yaml", "Home", StorageNetplan},
		{d + "/Home.nmconnection", "Home", StorageKeyfile},
		{"/etc/network/interfaces", "ifupdown", StorageOther},
		{"", "netplan-x", StorageNetplan},
	}
	for _, c := range cases {
		if got := storageOf(c.file, c.id, d, "u1"); got != c.want {
			t.Errorf("%s: %s want %s", c.file, got, c.want)
		}
	}
}

func TestProfileFromShow(t *testing.T) {
	row := connRow{Name: "netplan-wlan0-LabNet", UUID: "u", Device: "--", Priority: 3}
	m := parseKV("802-11-wireless.mode:ap\n", 10)
	if _, ok := profileFromShow(row, m); ok {
		t.Fatal("AP-mode connections are not client profiles")
	}
	m = parseKV(strings.Join([]string{
		"connection.autoconnect:yes", "connection.autoconnect-priority:5", "connection.autoconnect-retries:-1 (default)",
		"connection.interface-name:--", "connection.metered:yes",
		"802-11-wireless.ssid:Lab\\:Net", "802-11-wireless.hidden:yes", "802-11-wireless.cloned-mac-address:random",
		"802-11-wireless-security.key-mgmt:sae", "802-11-wireless-security.psk-flags:1 (agent-owned)",
		"ipv4.method:manual", "ipv4.addresses:192.0.2.5/24", "ipv4.gateway:192.0.2.1", "ipv4.dns:192.0.2.53,bogus", "ipv6.method:disabled",
	}, "\n"), 50)
	p, ok := profileFromShow(row, m)
	if !ok || p.SSID != "Lab:Net" || !p.Hidden || p.Security != SecWPA3 || p.HasPassphrase || p.AutoconnectPriority != 5 ||
		p.AutoconnectRetries != -1 || p.Metered != "yes" || p.MACRandomization != "random" || p.Interface != "" || p.ActiveDevice != "" ||
		p.IPv4.Address.String() != "192.0.2.5/24" || len(p.IPv4.DNS) != 1 || p.IPv6.Method != "disabled" {
		t.Fatalf("%+v", p)
	}
	for km, want := range map[string]Security{"none": SecOther, "wpa-eap": SecEnterprise, "owe": SecOther, "": SecNone} {
		p, _ := profileFromShow(row, map[string][]string{"802-11-wireless-security.key-mgmt": {km}})
		if p.Security != want || p.Metered != "unknown" || p.MACRandomization != "default" {
			t.Errorf("%q: %+v", km, p)
		}
	}
}
