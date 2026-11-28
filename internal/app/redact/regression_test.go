package redact

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"
)

// vendorCase is a realistic interaction: optional RX before the TX line, the
// TX as typed, and the secrets that must never be logged.
type vendorCase struct {
	name    string
	rx      string // RX observed before the TX (e.g. a password prompt)
	tx      string
	secrets []string
	keep    []string // non-secret text that must survive (sanity)
}

var vendorCases = []vendorCase{
	{name: "fortigate set password", tx: "set password Hunter2Pw!\r", secrets: []string{"Hunter2Pw!"}, keep: []string{"set password"}},
	{name: "fortigate set passwd", tx: "set passwd s3cr3tAdm\r", secrets: []string{"s3cr3tAdm"}},
	{name: "fortigate set password ENC", tx: "set password ENC SH2nlSm9QL9tapcHPXIqAXvX7vBJuuqu22hpa0JX0sBuKIo\r", secrets: []string{"SH2nlSm9QL9tapcHPXIqAXvX7vBJuuqu22hpa0JX0sBuKIo"}},
	{name: "fortigate psksecret ENC", tx: "set psksecret ENC tW2xYzQ9pskBlob==\r", secrets: []string{"tW2xYzQ9pskBlob=="}},
	{name: "fortigate psksecret quoted", tx: "set psksecret \"my vpn psk\"\r", secrets: []string{"my vpn psk"}},
	{name: "fortigate wifi passphrase", tx: "set passphrase WifiPass2024\r", secrets: []string{"WifiPass2024"}},
	{name: "fortigate radius key", tx: "set secret RadiusS3cret\r", secrets: []string{"RadiusS3cret"}},
	{name: "fortigate login prompt", rx: "FGT-LAB-A login: admin\r\nPassword: ", tx: "AdminLoginPw\r", secrets: []string{"AdminLoginPw"}},
	{name: "cisco enable secret 5", tx: "enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0\r", secrets: []string{"$1$mERr$hx5rVt7rPNoS4wqbXKX7m0"}},
	{name: "cisco enable secret plain", tx: "enable secret EnablePw9\r", secrets: []string{"EnablePw9"}},
	{name: "cisco username secret 9", tx: "username admin privilege 15 secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM\r", secrets: []string{"$9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM"}, keep: []string{"username admin privilege 15 secret"}},
	{name: "cisco username password 0", tx: "username netops password 0 NetOpsPw1\r", secrets: []string{"NetOpsPw1"}},
	{name: "cisco snmp community", tx: "snmp-server community PubC0mm RO\r", secrets: []string{"PubC0mm"}, keep: []string{"RO"}},
	{name: "cisco tacacs key 7", tx: "tacacs-server key 7 0822455D0A16\r", secrets: []string{"0822455D0A16"}},
	{name: "cisco key-string", tx: " key-string 7 KeyStr1ngX\r", secrets: []string{"KeyStr1ngX"}},
	{name: "cisco isakmp key", tx: "crypto isakmp key IsakmpK3y address 192.0.2.1\r", secrets: []string{"IsakmpK3y"}, keep: []string{"192.0.2.1"}},
	{name: "cisco snmpv3 user", tx: "snmp-server user u1 grp v3 auth sha AuthPass01 priv aes 128 PrivPass02\r", secrets: []string{"AuthPass01", "PrivPass02"}},
	{name: "cisco ospf md5", tx: " ip ospf message-digest-key 1 md5 OspfMd5Key\r", secrets: []string{"OspfMd5Key"}},
	{name: "cisco enable prompt", rx: "Router>enable\r\nPassword: ", tx: "EnPromptPw\r", secrets: []string{"EnPromptPw"}},
	{name: "junos plain-text-password new", rx: "[edit]\r\nadmin@srx# set system root-authentication plain-text-password\r\nNew password:", tx: "JunosNewPw1\r", secrets: []string{"JunosNewPw1"}},
	{name: "junos plain-text-password retype", rx: "\r\nRetype new password:", tx: "JunosNewPw1\r", secrets: []string{"JunosNewPw1"}},
	{name: "junos encrypted-password", tx: "set system login user ops authentication encrypted-password \"$6$abc$JunosHashValue\"\r", secrets: []string{"JunosHashValue"}},
	{name: "junos ike psk", tx: "set security ike policy p1 pre-shared-key ascii-text \"$9$IkePskJunos\"\r", secrets: []string{"IkePskJunos"}},
	{name: "junos snmp community", tx: "set snmp community JunComm authorization read-only\r", secrets: []string{"JunComm"}, keep: []string{"read-only"}},
	{name: "mikrotik user add", tx: "/user add name=ops group=full password=MikroPw7\r", secrets: []string{"MikroPw7"}, keep: []string{"group=full"}},
	{name: "mikrotik wpa2 key", tx: "/interface wireless security-profiles set default wpa2-pre-shared-key=WpaKey123\r", secrets: []string{"WpaKey123"}},
	{name: "huawei irreversible-cipher", tx: "local-user admin password irreversible-cipher HuaweiPw88\r", secrets: []string{"HuaweiPw88"}},
	{name: "aruba plaintext", tx: "password manager user-name admin plaintext ArubaPw55\r", secrets: []string{"ArubaPw55"}},
	{name: "url userinfo", tx: "copy scp://backup:UrlPassw0rd@192.0.2.10/cfg running-config\r", secrets: []string{"UrlPassw0rd"}, keep: []string{"192.0.2.10"}},
	{name: "bearer token", tx: "curl -H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.ZRrHA1JJJW8opsbCGfG_HACGpVUMN_a9IV7pAx_Zmeo' https://198.51.100.5/\r", secrets: []string{"eyJhbGciOiJIUzI1NiJ9.e30.ZRrHA1JJJW8opsbCGfG_HACGpVUMN_a9IV7pAx_Zmeo"}},
	{name: "aws key id", tx: "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\r", secrets: []string{"AKIAIOSFODNN7EXAMPLE"}},
	{name: "aws secret", tx: "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\r", secrets: []string{"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}},
	{name: "pem private key", tx: "-----BEGIN RSA PRIVATE KEY-----\rMIIEowIBAAKCAQEApemLINEone\rQ2xhdWRlUGVtTGluZVR3bw==\r-----END RSA PRIVATE KEY-----\rshow ver\r",
		secrets: []string{"MIIEowIBAAKCAQEApemLINEone", "Q2xhdWRlUGVtTGluZVR3bw=="}, keep: []string{"show ver"}},
	{name: "edited keyword", tx: "set passwo\x7f\x7fword EditedPw1\r", secrets: []string{"EditedPw1"}},
	{name: "tab completed keyword", tx: "set passw\tTabbedPw1\r", secrets: []string{"TabbedPw1"}},
	{name: "json secret", tx: "{\"username\":\"a\",\"password\":\"JsonPw!1\"}\n", secrets: []string{"JsonPw!1"}},
	{name: "hostapd passphrase", tx: "wpa_passphrase=HostapdPw9\n", secrets: []string{"HostapdPw9"}},
	{name: "ctrl-c abandoned line", tx: "set password AbandonedPw\x03", secrets: []string{"AbandonedPw"}},
}

type feedFunc func(s *Stream, b []byte) []byte

func feedWhole(s *Stream, b []byte) []byte { return s.Write(b) }

func feedBytes(s *Stream, b []byte) []byte {
	var out []byte
	for i := range b {
		out = append(out, s.Write(b[i:i+1])...)
	}
	return out
}

func feedRandom(seed int64) feedFunc {
	return func(s *Stream, b []byte) []byte {
		rnd := rand.New(rand.NewSource(seed))
		var out []byte
		for len(b) > 0 {
			n := 1 + rnd.Intn(7)
			if n > len(b) {
				n = len(b)
			}
			out = append(out, s.Write(b[:n])...)
			b = b[n:]
		}
		return out
	}
}

func TestVendorSecretsNeverLogged(t *testing.T) {
	if len(vendorCases) < 20 {
		t.Fatalf("need >= 20 vendor cases, have %d", len(vendorCases))
	}
	rs := MustCompile(nil, Options{})
	feeds := map[string]feedFunc{"whole": feedWhole, "bytewise": feedBytes, "rand1": feedRandom(1), "rand42": feedRandom(42)}
	for _, tc := range vendorCases {
		for fname, feed := range feeds {
			t.Run(tc.name+"/"+fname, func(t *testing.T) {
				s := NewStream(rs, Target{}, 0)
				if tc.rx != "" {
					// RX may itself arrive split
					for i := 0; i < len(tc.rx); i += 3 {
						j := min(i+3, len(tc.rx))
						s.ObserveRX([]byte(tc.rx[i:j]))
					}
				}
				out := feed(s, []byte(tc.tx))
				out = append(out, s.Flush()...)
				for _, sec := range tc.secrets {
					if bytes.Contains(out, []byte(sec)) {
						t.Fatalf("secret %q leaked in %q", sec, out)
					}
				}
				for _, k := range tc.keep {
					if !bytes.Contains(out, []byte(k)) {
						t.Fatalf("expected %q to survive in %q", k, out)
					}
				}
				if !bytes.Contains(out, rs.Replacement()) {
					t.Fatalf("no mask in %q", out)
				}
			})
		}
	}
}

// Whole-text redaction of the same commands (exports/diagnostics). Prompt
// cases need stream context and PEM uses LF in exports.
func TestVendorSecretsWholeText(t *testing.T) {
	rs := MustCompile(nil, Options{})
	var all strings.Builder
	var secrets []string
	for _, tc := range vendorCases {
		if tc.rx != "" || strings.Contains(tc.tx, "\x7f") || strings.Contains(tc.tx, "\x03") {
			continue
		}
		all.WriteString(strings.ReplaceAll(tc.tx, "\r", "\n"))
		secrets = append(secrets, tc.secrets...)
	}
	out := rs.RedactString(all.String(), Target{})
	for _, s := range secrets {
		if strings.Contains(out, s) {
			t.Errorf("secret %q leaked", s)
		}
	}
}
