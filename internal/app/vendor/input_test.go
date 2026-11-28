package vendor

import (
	"regexp"
	"strings"
	"testing"
)

// TestRiskRulesTerminalInput checks the shipped risk rules against input as it
// arrives from a terminal or macro: CR/CRLF-terminated and preceded by other lines.
func TestRiskRulesTerminalInput(t *testing.T) {
	r := builtin(t)
	for _, info := range r.Profiles() {
		p, _ := r.Get(info.ID)
		rules := r.RiskRules(info.ID)
		for i, d := range p.Risk.Risk {
			re := regexp.MustCompile(rules[i].Pattern)
			for _, ex := range d.Match {
				for _, in := range []string{ex + "\r", ex + "\r\n", ex + "\n", "configure terminal\n" + ex, "conf t\r\n" + ex + "\r"} {
					if !re.MatchString(in) {
						t.Errorf("%s/%s: %q not matched", info.ID, d.ID, in)
					}
				}
			}
			for _, ex := range d.NoMatch {
				if re.MatchString(ex+"\r") || re.MatchString("show version\n"+ex+"\r\n") {
					t.Errorf("%s/%s: benign %q matched", info.ID, d.ID, ex)
				}
			}
		}
	}
}

// redact applies rules the way the consumer does: mask capture group 1 when
// present, else the whole match.
func redact(rules []*regexp.Regexp, s string) string {
	for _, re := range rules {
		s = re.ReplaceAllStringFunc(s, func(m string) string {
			sub := re.FindStringSubmatchIndex(m)
			if len(sub) >= 4 && sub[2] >= 0 {
				return m[:sub[2]] + "****" + m[sub[3]:]
			}
			return "****"
		})
	}
	return s
}

func TestRedactionRemovesSecrets(t *testing.T) {
	r := builtin(t)
	cases := []struct{ vendor, line, secret string }{
		{"fortinet", "set password ENC SH2aBcDeF0000", "SH2aBcDeF0000"},
		{"fortinet", `set psksecret ENC "x1y2z3"`, "x1y2z3"},
		{"fortinet", "set passwd s3cr3t", "s3cr3t"},
		{"cisco", "enable secret 9 $9$abcdefghij", "$9$abcdefghij"},
		{"cisco", "enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0", "$1$mERr$hx5rVt7rPNoS4wqbXKX7m0"},
		{"cisco", "enable password 7 0822455D0A16", "0822455D0A16"},
		{"cisco", "username admin privilege 15 secret 9 $9$xyzsecret", "$9$xyzsecret"},
		{"cisco", "username ops password 0 plainpass", "plainpass"},
		{"cisco", "snmp-server community lab-ro RO", "lab-ro"},
		{"cisco", " key-string 7 104D000A0618", "104D000A0618"},
		{"cisco", "crypto isakmp key labpsk123 address 192.0.2.1", "labpsk123"},
		{"cisco", "tacacs-server key 7 0822455D0A16", "0822455D0A16"},
		{"juniper", `encrypted-password "$6$abc$defghi";`, "$6$abc$defghi"},
		{"juniper", `set system root-authentication encrypted-password "$6$rootpw$x"`, "$6$rootpw$x"},
		{"juniper", `secret "$9$abcdefABC";`, "$9$abcdefABC"},
		{"juniper", `pre-shared-key ascii-text "$9$pskpskpsk";`, "$9$pskpskpsk"},
		{"paloalto", "set mgt-config users admin phash $5$abcdefgh$ijklmnop", "$5$abcdefgh$ijklmnop"},
		{"paloalto", "set network ike gateway gw1 authentication pre-shared-key key -AQ==secretkey", "-AQ==secretkey"},
		{"arista", "enable secret sha512 $6$saltsalt$hashhash", "$6$saltsalt$hashhash"},
		{"arista", "username admin privilege 15 secret sha512 $6$abc$def", "$6$abc$def"},
		{"arista", "snmp-server community lab-ro ro", "lab-ro"},
		{"arista", "   neighbor 192.0.2.2 password 7 AbCdEf==", "AbCdEf=="},
		{"huawei", "local-user admin password irreversible-cipher $1c$abcdefg$", "$1c$abcdefg$"},
		{"huawei", "snmp-agent community read cipher %^%#labcomm%^%#", "%^%#labcomm%^%#"},
		{"huawei", "pre-shared-key cipher %^%#psk%^%#", "%^%#psk%^%#"},
		{"mikrotik", "/user add name=ops password=s3cretpw group=full", "s3cretpw"},
		{"mikrotik", `set [ find default=yes ] wpa2-pre-shared-key="wifi-psk-1"`, "wifi-psk-1"},
		{"mikrotik", "/interface wireguard add private-key=\"cGxhY2Vob2xkZXI=\" name=wg0", "cGxhY2Vob2xkZXI="},
		{"aruba", "user admin group administrators password ciphertext AQBapLabCipher", "AQBapLabCipher"},
		{"aruba", "radius-server host 192.0.2.5 key ciphertext AQBapRadius", "AQBapRadius"},
		{"aruba", "snmp-server community lab-ro", "lab-ro"},
		{"aruba", "local-user admin class manage\n password hash $h$labhash", "$h$labhash"},
		{"aruba", " password cipher $c$3$labcipher", "$c$3$labcipher"},
		{"aruba", "snmp-agent community read cipher $c$3$comm", "$c$3$comm"},
		{"extreme", `configure account admin encrypted "$5$labhash"`, "$5$labhash"},
		{"extreme", "configure snmp add community readonly labcomm", "labcomm"},
		{"extreme", "snmp-server community labcomm group readgrp", "labcomm"},
		{"dell", "username admin password $6$saltsalt$hash role sysadmin", "$6$saltsalt$hash"},
		{"dell", "enable password 7 b125455cf679b208", "b125455cf679b208"},
		{"dell", "snmp-server community lab-ro ro", "lab-ro"},
	}
	compiled := map[string][]*regexp.Regexp{}
	for _, c := range cases {
		rs, ok := compiled[c.vendor]
		if !ok {
			for _, rule := range r.RedactionRules(c.vendor) {
				rs = append(rs, regexp.MustCompile(rule.Pattern))
			}
			compiled[c.vendor] = rs
		}
		out := redact(rs, c.line)
		if strings.Contains(out, c.secret) {
			t.Errorf("%s: %q -> %q still contains secret %q", c.vendor, c.line, out, c.secret)
		}
	}
}
