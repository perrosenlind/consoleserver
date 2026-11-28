package plugin

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const validYAML = `
id: com.example.test
name: Test
version: 1.2.3-rc.1+build
api_version: 1
author: someone
description: d
entry: bin/plugin.wasm
extension_points: [fingerprinter, mcp_tools]
capabilities:
  serial.read: true
  serial.write: true
  shell: true
  network.tools: true
  network.raw: true
  filesystem:
    - {path: configs, mode: ro}
    - {path: exports, mode: rw}
  secrets: {names: [tacacs, snmp], read: true}
  mcp.expose: true
  http.outbound: {hosts: [example.com, "*.lab.example", "192.0.2.1:8443"]}
limits:
  memory_pages: 256
  call_timeout: 500ms
  max_instances: 2
  host_call_budget: 50
  kv_quota_bytes: 2048
data: [rules.yaml]
`

func TestParseManifestValid(t *testing.T) {
	m, err := ParseManifest([]byte(validYAML))
	if err != nil {
		t.Fatal(err)
	}
	if m.Limits.CallTimeout != 500*1e6 || m.Limits.MaxInstances != 2 || !m.Capabilities.SerialWrite || m.Capabilities.Secrets.Names[1] != "snmp" {
		t.Fatalf("%+v", m)
	}
	if !m.Has(EPMCPTools) || m.Has(EPRiskRules) {
		t.Fatal("Has")
	}
}

func TestManifestDefaults(t *testing.T) {
	m, err := ParseManifest([]byte("id: a\nname: A\nversion: 0.0.1\napi_version: 1\nentry: p.wasm\nextension_points: [risk_rules]\ncapabilities: {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	l := m.Limits
	if l.MemoryPages != DefaultMemoryPages || time.Duration(l.CallTimeout) != DefaultCallTimeout || l.MaxInstances != 1 ||
		l.HostCallBudget != DefaultHostCallBudget || l.KVQuotaBytes != DefaultKVQuota {
		t.Fatalf("%+v", l)
	}
}

func TestParseManifestInvalid(t *testing.T) {
	base := "id: a\nname: A\nversion: 1.0.0\napi_version: 1\nentry: p.wasm\nextension_points: [fingerprinter]\n"
	cases := map[string]string{
		"unknown_key":      base + "capabilitiez: {}\n",
		"unknown_cap":      base + "capabilities: {serial.readwrite: true}\n",
		"bad_id":           strings.Replace(base, "id: a", "id: A_B", 1),
		"no_name":          strings.Replace(base, "name: A", "name: ''", 1),
		"bad_version":      strings.Replace(base, "1.0.0", "1.0", 1),
		"api_version":      strings.Replace(base, "api_version: 1", "api_version: 2", 1),
		"entry_abs":        strings.Replace(base, "p.wasm", "/p.wasm", 1),
		"entry_dotdot":     strings.Replace(base, "p.wasm", "../p.wasm", 1),
		"entry_ext":        strings.Replace(base, "p.wasm", "p.so", 1),
		"entry_empty":      strings.Replace(base, "entry: p.wasm", "entry: ''", 1),
		"no_ep":            strings.Replace(base, "[fingerprinter]", "[]", 1),
		"unknown_ep":       strings.Replace(base, "[fingerprinter]", "[teleporter]", 1),
		"dup_ep":           strings.Replace(base, "[fingerprinter]", "[fingerprinter, fingerprinter]", 1),
		"mcp_no_expose":    strings.Replace(base, "[fingerprinter]", "[mcp_tools]", 1),
		"expose_no_mcp":    base + "capabilities: {mcp.expose: true}\n",
		"fs_abs":           base + "capabilities: {filesystem: [{path: /etc, mode: ro}]}\n",
		"fs_mode":          base + "capabilities: {filesystem: [{path: etc, mode: x}]}\n",
		"secrets_empty":    base + "capabilities: {secrets: {names: []}}\n",
		"secrets_bad":      base + "capabilities: {secrets: {names: ['a b']}}\n",
		"http_empty":       base + "capabilities: {http.outbound: {hosts: []}}\n",
		"http_star":        base + "capabilities: {http.outbound: {hosts: ['*']}}\n",
		"http_bad":         base + "capabilities: {http.outbound: {hosts: ['http://x']}}\n",
		"http_port":        base + "capabilities: {http.outbound: {hosts: ['x:99999']}}\n",
		"data_dotdot":      base + "data: ['../x']\n",
		"data_reserved":    base + "data: [plugin.yaml]\n",
		"mem_big":          base + "limits: {memory_pages: 99999}\n",
		"timeout_big":      base + "limits: {call_timeout: 10m}\n",
		"timeout_neg":      base + "limits: {call_timeout: -1s}\n",
		"inst_big":         base + "limits: {max_instances: 9}\n",
		"budget_big":       base + "limits: {host_call_budget: 999999}\n",
		"kv_big":           base + "limits: {kv_quota_bytes: 999999999}\n",
		"long_description": base + "description: " + strings.Repeat("x", 3000) + "\n",
		"not_yaml":         "{{{",
		"too_big":          strings.Repeat("#", 70<<10),
	}
	for name, y := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseManifest([]byte(y)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	_, err := ParseManifest([]byte(strings.Replace(base, "1.0.0", "x", 1)))
	var ve *ValidationError
	if !errors.As(err, &ve) || len(ve.Problems) != 1 || !strings.Contains(err.Error(), "semver") {
		t.Fatalf("%v", err)
	}
}

func TestCheckRelPath(t *testing.T) {
	for p, ok := range map[string]bool{"a": true, "a/b.wasm": true, "": false, "/a": false, "a\\b": false, "a/../b": false,
		"..": false, ".": false, "./a": false, "a/": false, strings.Repeat("a", 300): false, "a\x00": false} {
		if (checkRelPath(p) == nil) != ok {
			t.Errorf("%q", p)
		}
	}
}

func TestSummary(t *testing.T) {
	m, err := ParseManifest([]byte(validYAML))
	if err != nil {
		t.Fatal(err)
	}
	s := m.Summary()
	if s.MaxRisk != RiskHigh || s.PluginID != "com.example.test" {
		t.Fatalf("%+v", s)
	}
	caps := map[string]int{}
	for _, p := range s.Permissions {
		caps[p.Capability]++
	}
	for _, c := range []string{"serial.read", "serial.write", "shell", "network.tools", "network.raw", "secrets", "mcp.expose", "http.outbound"} {
		if caps[c] != 1 {
			t.Errorf("missing %s", c)
		}
	}
	if caps["filesystem"] != 2 {
		t.Error("filesystem lines")
	}
	for _, want := range []string{"Read the plaintext of secrets: snmp, tacacs", "Read and write files in \"exports\"", "Memory: up to 16 MiB", "Time: 500ms per call"} {
		if !strings.Contains(s.Text, want) {
			t.Errorf("summary text missing %q:\n%s", want, s.Text)
		}
	}
	// handle-only secrets and read-only fs are medium; nothing = low
	m2 := testManifest("x")
	m2.Capabilities = Capabilities{Secrets: &SecretsGrant{Names: []string{"a"}}, Filesystem: []FSGrant{{"c", FSReadOnly}}}
	if s := m2.Summary(); s.MaxRisk != RiskMedium || !strings.Contains(s.Text, "opaque handles") {
		t.Fatalf("%+v", s)
	}
	m3 := testManifest("y")
	if s := m3.Summary(); s.MaxRisk != RiskLow || s.Permissions[0].Capability != "none" {
		t.Fatalf("%+v", s)
	}
}

func TestEscalates(t *testing.T) {
	prev := Capabilities{SerialRead: true, Filesystem: []FSGrant{{"configs", FSReadWrite}},
		Secrets: &SecretsGrant{Names: []string{"a"}}, HTTPOutbound: &HTTPGrant{Hosts: []string{"Example.com"}}}
	cases := []struct {
		name string
		next Capabilities
		want []string
	}{
		{"same", prev, nil},
		{"subset", Capabilities{Filesystem: []FSGrant{{"configs/sub", FSReadOnly}}}, nil},
		{"none", Capabilities{}, nil},
		{"bools", Capabilities{SerialWrite: true, Shell: true, NetworkTools: true, NetworkRaw: true, MCPExpose: true},
			[]string{"serial.write", "shell", "network.tools", "network.raw", "mcp.expose"}},
		{"fs_new", Capabilities{Filesystem: []FSGrant{{"other", FSReadOnly}}}, []string{"filesystem:other:ro"}},
		{"fs_prefix_trick", Capabilities{Filesystem: []FSGrant{{"configsx", FSReadOnly}}}, []string{"filesystem:configsx:ro"}},
		{"secret_new", Capabilities{Secrets: &SecretsGrant{Names: []string{"a", "b"}}}, []string{"secrets:b"}},
		{"secret_read", Capabilities{Secrets: &SecretsGrant{Names: []string{"a"}, Read: true}}, []string{"secrets.read"}},
		{"http_new", Capabilities{HTTPOutbound: &HTTPGrant{Hosts: []string{"example.com", "evil.example"}}}, []string{"http.outbound:evil.example"}},
	}
	for _, c := range cases {
		got := Escalates(prev, c.next)
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	if got := Escalates(Capabilities{}, Capabilities{Secrets: &SecretsGrant{Names: []string{"x"}}, HTTPOutbound: &HTTPGrant{Hosts: []string{"h"}}}); len(got) != 2 {
		t.Fatal(got)
	}
	if fsCovers(FSGrant{"a", FSReadOnly}, FSGrant{"a", FSReadWrite}) {
		t.Fatal("ro covers rw")
	}
}
