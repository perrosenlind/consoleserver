package vendor

import (
	"io/fs"
	"testing"
	"testing/fstest"

	vendorprofiles "github.com/perrosenlind/consoleserver/vendor-profiles"
)

// acme* are a minimal, self-contained vendor used by unit tests.
const acmeProfile = `
id: acme
name: Acme Networks
platforms:
  - {id: rx, name: AcmeRX}
  - {id: sw, name: AcmeSwitch}
fingerprint:
  prompts:
    - {id: prompt, pattern: '^(?P<hostname>[\w-]+)\$ ?', weight: 20, evidence: 10}
  banners:
    - {id: banner, pattern: '^Welcome to Acme(?P<platform>RX|OS) ', weight: 70, map: {platform: {rx: rx, os: sw}}}
  rules:
    - {id: ver, pattern: '^AcmeOS version (?P<version>\S+) on (?P<model>\S+)', weight: 90, platform: rx}
    - {id: serial, pattern: '^Serial: (?P<serial>\S+)', weight: 50, evidence: 0}
    - {id: ha, pattern: '^HA state: (?P<ha_role>\w+)', weight: 40, evidence: 0, map: {ha_role: {master: primary}}}
    - {id: sw, pattern: 'acmeswitch', ignore_case: true, weight: 60, platform: sw, set: {model: ASW-1}}
  probes:
    - {id: wake, command: "\r", kind: passive}
    - {id: ver, command: show version, kind: active, platforms: [rx]}
`

const acmeCLI = `
synonyms:
  packet capture: [snoop]
commands:
  - {template: 'show version', description: 'Show software version', tags: [version]}
  - {template: 'show interface {name}', description: 'Interface status and counters', tags: [interface errors]}
  - {template: 'show ip route', description: 'Routing table', tags: [routing table], platforms: [rx]}
  - {template: 'show ip bgp summary', description: 'BGP peers', tags: [bgp neighbors], platforms: [rx]}
  - {template: 'snoop {interface}', description: 'Capture packets', keywords: [tcpdump]}
  - {template: 'reload', description: 'Restart the device', tags: [reboot], risk: high}
  - {template: 'set vlan {id}', description: 'Configure a VLAN', mode: config, platforms: [sw]}
`

const acmeRisk = `
risk:
  - {id: reload, name: Reload, pattern: '^\s*reload\b', match: [reload], nomatch: [show reload]}
  - {id: erase, name: Erase, pattern: '^\s*erase\b', action: block, enabled: false}
redaction:
  - {id: pw, name: Password, pattern: 'password (\S+)', match: [password s3cret], nomatch: [show users]}
`

const acmeHighlight = `
rules:
  - {class: prompt, pattern: '^[\w-]+\$'}
  - {class: keyword, pattern: '\b(show|set)\b', flags: i}
`

const acmeCapture = `
procedures:
  - id: rx
    platforms: [rx]
    prompt: '^[\w-]+\$ ?$'
    paging_disable: [terminal length 0]
    capture_command: show config
    start_marker: '^! begin'
    end_marker: '^! end'
    strip: ['^--More--$']
    deploy: {strategy: paste-config-mode, enter: [configure], exit: [end], error_patterns: ['^% ']}
  - id: default
    prompt: '^[\w-]+\$ ?$'
    capture_command: show config
    deploy: {strategy: commit, commit: [commit]}
`

// testFS returns an FS with the real schemas plus the given files (manifest
// and common default to minimal valid documents).
func testFS(t testing.TB, files map[string]string) fstest.MapFS {
	t.Helper()
	m := fstest.MapFS{
		FileManifest: {Data: []byte("schema_version: 1\nversion: \"0.0.1\"\n")},
		FileCommon:   {Data: []byte("synonyms:\n  reboot: [reload]\nhighlight:\n  rules:\n    - {class: ip, pattern: '\\b\\d+\\.\\d+\\.\\d+\\.\\d+\\b'}\n")},
	}
	ents, err := fs.ReadDir(vendorprofiles.FS, schemaDirName)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		b, err := fs.ReadFile(vendorprofiles.FS, schemaDirName+"/"+e.Name())
		if err != nil {
			t.Fatal(err)
		}
		m[schemaDirName+"/"+e.Name()] = &fstest.MapFile{Data: b}
	}
	for k, v := range files {
		if v == "" {
			delete(m, k)
			continue
		}
		m[k] = &fstest.MapFile{Data: []byte(v)}
	}
	return m
}

func acmeFiles() map[string]string {
	return map[string]string{
		"acme/" + FileProfile:   acmeProfile,
		"acme/" + FileCLI:       acmeCLI,
		"acme/" + FileRisk:      acmeRisk,
		"acme/" + FileHighlight: acmeHighlight,
		"acme/" + FileCapture:   acmeCapture,
	}
}

func acmeRegistry(t testing.TB) *Registry {
	t.Helper()
	r, err := Load(Options{BuiltIn: testFS(t, acmeFiles())})
	if err != nil {
		t.Fatal(err)
	}
	return r
}
