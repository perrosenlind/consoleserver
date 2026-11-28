package vendor

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func TestLoadAcme(t *testing.T) {
	r := acmeRegistry(t)
	if r.Version() != "0.0.1" || r.BuiltinVersion() != "0.0.1" || r.Manifest().SchemaVersion != 1 {
		t.Fatalf("manifest: %+v", r.Manifest())
	}
	p, ok := r.Get("acme")
	if !ok || p.Origin != "builtin" || len(p.CLI.Commands) != 7 {
		t.Fatalf("acme: %+v", p)
	}
	// defaults applied
	if c := p.CLI.Commands[0]; c.ID != "show-version" || c.Mode != ModeExec || c.Risk != RiskLow {
		t.Fatalf("defaults: %+v", c)
	}
	if p.Risk.Risk[0].Action != "approval" {
		t.Fatal("default action")
	}
	if _, ok := r.Get("nope"); ok {
		t.Fatal("unexpected vendor")
	}
}

func TestLoadBuiltinErrors(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"missing schema", map[string]string{"schema/risk.schema.json": ""}, "risk.schema.json"},
		{"broken schema", map[string]string{"schema/risk.schema.json": "{"}, "risk.schema.json"},
		{"missing manifest", map[string]string{FileManifest: ""}, "manifest"},
		{"invalid manifest", map[string]string{FileManifest: "schema_version: 2\nversion: x\n"}, "manifest"},
		{"invalid common", map[string]string{FileCommon: "highlight: {rules: [{class: bogus, pattern: x}]}\n"}, "common"},
		{"common highlight", map[string]string{FileCommon: "highlight: {rules: [{class: ip, pattern: '(?i)x'}]}\n"}, "common"},
		{"id mismatch", map[string]string{"acme/" + FileProfile: strings.Replace(acmeProfile, "id: acme", "id: other", 1)}, "must equal directory"},
		{"missing profile", map[string]string{"acme/" + FileProfile: ""}, "profile.yaml"},
		{"bad yaml", map[string]string{"acme/" + FileCLI: "commands: [\n"}, "yaml"},
		{"schema violation", map[string]string{"acme/" + FileCLI: "commands: [{template: x}]\n"}, "missing required"},
		{"bad risk", map[string]string{"acme/" + FileRisk: "risk: [{id: x, name: x, pattern: '('}]\n"}, "risk x"},
		{"bad highlight", map[string]string{"acme/" + FileHighlight: "rules: [{class: bogus, pattern: x}]\n"}, "not in enum"},
		{"bad capture", map[string]string{"acme/" + FileCapture: "procedures: []\n"}, "fewer than"},
		{"bad risk file", map[string]string{"acme/" + FileRisk: "risk: 5\n"}, "expected array"},
		{"bad highlight file", map[string]string{"acme/" + FileHighlight: "rules: 5\n"}, "expected array"},
		{"bad capture file", map[string]string{"acme/" + FileCapture: "procedures: 5\n"}, "expected array"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			files := acmeFiles()
			for k, v := range c.files {
				files[k] = v
			}
			_, err := Load(Options{BuiltIn: testFS(t, files)})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want containing %q", err, c.want)
			}
		})
	}
}

func TestLoadTooManyVendors(t *testing.T) {
	files := map[string]string{}
	for i := 0; i <= maxVendors; i++ {
		files[fmt.Sprintf("v%02d/x.yaml", i)] = "x: 1\n"
	}
	if _, err := Load(Options{BuiltIn: testFS(t, files)}); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadFileTooLarge(t *testing.T) {
	big := "commands:\n" + strings.Repeat("# padding padding padding padding\n", maxFileSize/30)
	files := acmeFiles()
	files["acme/"+FileCLI] = big
	if _, err := Load(Options{BuiltIn: testFS(t, files)}); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("err = %v", err)
	}
}

func TestEmptyOptionalDocument(t *testing.T) {
	files := acmeFiles()
	files["acme/"+FileRisk] = "# nothing yet\n"
	r, err := Load(Options{BuiltIn: testFS(t, files)})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.RiskRules("acme")) != 0 {
		t.Fatal("expected no risk rules")
	}
}

func TestOverlay(t *testing.T) {
	base := testFS(t, acmeFiles())
	overlay := fstest.MapFS{
		// Replace one command by id and add one.
		"acme/" + FileCLI: {Data: []byte(`
synonyms: {uptime: [version]}
commands:
  - {id: show-version, template: 'show version detail', description: 'Version (override)'}
  - {template: 'show clock', description: 'Show time'}
`)},
		"acme/" + FileRisk: {Data: []byte(`
risk:
  - {id: reload, name: Reload, pattern: '^reload', enabled: false}
  - {id: zap, name: Zap, pattern: '^zap'}
redaction:
  - {id: pw, name: Password, pattern: 'pass (\S+)'}
  - {id: key, name: Key, pattern: 'key (\S+)'}
`)},
		"acme/" + FileHighlight: {Data: []byte("rules: [{class: error, pattern: 'boom'}]\n")},
		"acme/" + FileCapture:   {Data: []byte("procedures: [{id: only, prompt: '#', capture_command: show conf, deploy: {strategy: paste}}]\n")},
		// New vendor.
		"newco/" + FileProfile: {Data: []byte("id: newco\nname: NewCo\nplatforms: [{id: os, name: NewOS}]\nfingerprint: {rules: [{id: v, pattern: '^NewOS (?P<version>\\S+)', weight: 90}]}\n")},
		// Broken vendor: keeps nothing (new) and warns.
		"broken/" + FileProfile: {Data: []byte("id: broken\n")},
		// Vendor without profile.
		"ghost/" + FileCLI: {Data: []byte("commands: []\n")},
		// Empty dir entries are ignored.
		"empty/readme.txt": {Data: []byte("x")},
		FileCommon:         {Data: []byte("highlight: {rules: [{class: mac, pattern: 'aa:bb'}]}\n")},
	}
	r, err := Load(Options{BuiltIn: base, Overlay: overlay})
	if err != nil {
		t.Fatal(err)
	}
	w := strings.Join(r.Warnings(), "\n")
	if !strings.Contains(w, "vendor broken") || !strings.Contains(w, "vendor ghost") || len(r.Warnings()) != 2 {
		t.Fatalf("warnings: %v", r.Warnings())
	}
	p, _ := r.Get("acme")
	if p.Origin != "override" || len(p.CLI.Commands) != 8 || p.CLI.Commands[0].Template != "show version detail" {
		t.Fatalf("cli merge: %+v", p.CLI.Commands)
	}
	if p.CLI.Synonyms["uptime"] == nil || p.CLI.Synonyms["packet capture"] == nil {
		t.Fatal("synonyms not merged")
	}
	rr := r.RiskRules("acme")
	if len(rr) != 3 || rr[0].Enabled {
		t.Fatalf("risk merge: %+v", rr)
	}
	if len(r.RedactionRules("acme")) != 2 {
		t.Fatal("redaction merge")
	}
	if hs := r.HighlightRules("acme"); hs.Rules[0].Pattern != "boom" || hs.Rules[1].Pattern != "aa:bb" {
		t.Fatalf("highlight: %+v", hs)
	}
	if _, ok := r.Get("newco"); !ok {
		t.Fatal("newco not added")
	}
	if _, ok := r.Get("broken"); ok {
		t.Fatal("broken added")
	}
	if res := r.Fingerprint("NewOS 1.2.3\n"); res.Vendor != "newco" || res.Fields["version"].Value != "1.2.3" || res.Platform != "os" {
		t.Fatalf("newco fingerprint: %+v", res)
	}
}

func TestOverlayProfileReplaceKeepsOtherFiles(t *testing.T) {
	overlay := fstest.MapFS{
		"acme/" + FileProfile: {Data: []byte(strings.Replace(acmeProfile, "Acme Networks", "Acme Override", 1))},
	}
	r, err := Load(Options{BuiltIn: testFS(t, acmeFiles()), Overlay: overlay})
	if err != nil || len(r.Warnings()) != 0 {
		t.Fatal(err, r.Warnings())
	}
	p, _ := r.Get("acme")
	if p.Name != "Acme Override" || len(p.CLI.Commands) != 7 || len(p.Capture.Procedures) != 2 {
		t.Fatalf("profile replace: %+v", p)
	}
}

func TestOverlayBadOverrideKeepsBuiltin(t *testing.T) {
	cases := map[string]fstest.MapFS{
		"bad cli":        {"acme/" + FileCLI: {Data: []byte("commands: [{template: 'x {', description: d}]\n")}},
		"bad profile":    {"acme/" + FileProfile: {Data: []byte("id: acme\n")}},
		"id mismatch":    {"acme/" + FileProfile: {Data: []byte(strings.Replace(acmeProfile, "id: acme", "id: zzz", 1))}},
		"bad common":     {FileCommon: {Data: []byte("highlight: {rules: [{class: ip, pattern: '(?P<x>a)'}]}\n")}},
		"bad common doc": {FileCommon: {Data: []byte("nope: 1\n")}},
	}
	for name, ov := range cases {
		t.Run(name, func(t *testing.T) {
			r, err := Load(Options{BuiltIn: testFS(t, acmeFiles()), Overlay: ov})
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Warnings()) != 1 {
				t.Fatalf("warnings: %v", r.Warnings())
			}
			p, _ := r.Get("acme")
			if p.Origin != "builtin" || len(p.CLI.Commands) != 7 {
				t.Fatalf("builtin not kept: %+v", p)
			}
			if hs := r.HighlightRules(""); len(hs.Rules) != 1 {
				t.Fatalf("common replaced: %+v", hs)
			}
		})
	}
}

func signedOverlay(t *testing.T, priv ed25519.PrivateKey, files map[string]string, tamper bool) fstest.MapFS {
	t.Helper()
	fsys := fstest.MapFS{}
	var man strings.Builder
	man.WriteString("schema_version: 1\nversion: \"2.0.0\"\nfiles:\n")
	for name, data := range files {
		sum := sha256.Sum256([]byte(data))
		fmt.Fprintf(&man, "  %s: %s\n", name, hex.EncodeToString(sum[:]))
		if tamper {
			data += "# tampered\n"
		}
		fsys[name] = &fstest.MapFile{Data: []byte(data)}
	}
	mb := []byte(man.String())
	fsys[FileManifest] = &fstest.MapFile{Data: mb}
	if priv != nil {
		fsys[FileSignature] = &fstest.MapFile{Data: []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, mb)))}
	}
	return fsys
}

func TestSignedOverlay(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	files := map[string]string{"acme/" + FileCLI: "commands: [{template: 'show clock', description: 'time'}]\n"}
	base := testFS(t, acmeFiles())

	t.Run("valid", func(t *testing.T) {
		r, err := Load(Options{BuiltIn: base, Overlay: signedOverlay(t, priv, files, false), PublicKeys: []ed25519.PublicKey{otherPub, pub}, RequireSigned: true})
		if err != nil || len(r.Warnings()) != 0 {
			t.Fatal(err, r.Warnings())
		}
		if r.Version() != "2.0.0" || r.BuiltinVersion() != "0.0.1" || len(r.Manifest().Files) != 1 {
			t.Fatalf("version %s / %s", r.Version(), r.BuiltinVersion())
		}
		if p, _ := r.Get("acme"); len(p.CLI.Commands) != 8 {
			t.Fatal("overlay not applied")
		}
	})
	reject := []struct {
		name string
		opts Options
		want string
	}{
		{"wrong key", Options{Overlay: signedOverlay(t, otherPriv, files, false), PublicKeys: []ed25519.PublicKey{pub}}, "does not verify"},
		{"tampered", Options{Overlay: signedOverlay(t, priv, files, true), PublicKeys: []ed25519.PublicKey{pub}}, "sha256 mismatch"},
		{"unsigned required", Options{Overlay: signedOverlay(t, nil, files, false), PublicKeys: []ed25519.PublicKey{pub}, RequireSigned: true}, "manifest.sig missing"},
		{"no keys required", Options{Overlay: signedOverlay(t, priv, files, false), RequireSigned: true}, "no public keys"},
		{"no manifest required", Options{Overlay: fstest.MapFS{"acme/" + FileCLI: {Data: []byte(files["acme/"+FileCLI])}}, RequireSigned: true}, "signed manifest required"},
		{"bad manifest", Options{Overlay: fstest.MapFS{FileManifest: {Data: []byte("version: 1\n")}}}, "runtime manifest"},
		{"bad signature encoding", Options{Overlay: fstest.MapFS{FileManifest: {Data: []byte("schema_version: 1\nversion: \"1.0.0\"\n")}, FileSignature: {Data: []byte("!!!")}}, PublicKeys: []ed25519.PublicKey{pub}}, "manifest.sig"},
	}
	for _, c := range reject {
		t.Run(c.name, func(t *testing.T) {
			c.opts.BuiltIn = base
			r, err := Load(c.opts)
			if err != nil {
				t.Fatal(err)
			}
			w := strings.Join(r.Warnings(), "\n")
			if !strings.Contains(w, c.want) {
				t.Fatalf("warnings %q, want %q", w, c.want)
			}
			if p, _ := r.Get("acme"); len(p.CLI.Commands) != 7 {
				t.Fatal("overlay applied despite rejection")
			}
		})
	}
	t.Run("unlisted file", func(t *testing.T) {
		ov := signedOverlay(t, priv, files, false)
		ov["acme/"+FileRisk] = &fstest.MapFile{Data: []byte("risk: []\n")}
		r, _ := Load(Options{BuiltIn: base, Overlay: ov, PublicKeys: []ed25519.PublicKey{pub}})
		if !strings.Contains(strings.Join(r.Warnings(), ""), "not listed") {
			t.Fatalf("warnings: %v", r.Warnings())
		}
	})
	t.Run("manifest without files but signed required", func(t *testing.T) {
		mb := []byte("schema_version: 1\nversion: \"1.0.0\"\n")
		ov := fstest.MapFS{
			FileManifest:      {Data: mb},
			FileSignature:     {Data: []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, mb)))},
			"acme/" + FileCLI: {Data: []byte(files["acme/"+FileCLI])},
			FileCommon:        {Data: []byte("highlight: {rules: []}\n")},
		}
		r, _ := Load(Options{BuiltIn: base, Overlay: ov, PublicKeys: []ed25519.PublicKey{pub}, RequireSigned: true})
		if len(r.Warnings()) != 2 || !strings.Contains(r.Warnings()[0], "not covered") {
			t.Fatalf("warnings: %v", r.Warnings())
		}
	})
	t.Run("unsigned manifest accepted when not required", func(t *testing.T) {
		r, _ := Load(Options{BuiltIn: base, Overlay: signedOverlay(t, nil, files, false)})
		if len(r.Warnings()) != 0 || r.Version() != "2.0.0" {
			t.Fatalf("warnings: %v", r.Warnings())
		}
	})
}

func TestLoadDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "acme"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "acme", FileCLI), []byte("commands: [{template: 'show clock', description: 'time'}]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := Load(Options{BuiltIn: testFS(t, acmeFiles()), Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := r.Get("acme"); len(p.CLI.Commands) != 8 {
		t.Fatal("dir overlay not applied")
	}
	// A missing directory is not an error.
	if _, err := Load(Options{BuiltIn: testFS(t, acmeFiles()), Dir: filepath.Join(dir, "missing")}); err != nil {
		t.Fatal(err)
	}
}

func TestOverlayTooManyVendors(t *testing.T) {
	ov := fstest.MapFS{}
	for i := 0; i <= maxVendors; i++ {
		ov[fmt.Sprintf("v%02d/%s", i, FileCLI)] = &fstest.MapFile{Data: []byte("commands: []\n")}
	}
	r, _ := Load(Options{BuiltIn: testFS(t, acmeFiles()), Overlay: ov})
	if !strings.Contains(strings.Join(r.Warnings(), ""), "too many") {
		t.Fatalf("warnings: %v", r.Warnings())
	}
	// Exactly at the limit: new vendors beyond capacity are refused individually.
	ov = fstest.MapFS{}
	for i := 0; i < maxVendors; i++ {
		ov[fmt.Sprintf("v%02d/%s", i, FileProfile)] = &fstest.MapFile{Data: []byte(fmt.Sprintf("id: v%02d\nname: V\nplatforms: [{id: p, name: P}]\nfingerprint: {}\n", i))}
	}
	r, _ = Load(Options{BuiltIn: testFS(t, acmeFiles()), Overlay: ov})
	if len(r.Profiles()) != maxVendors || !strings.Contains(strings.Join(r.Warnings(), ""), "too many vendors") {
		t.Fatalf("profiles %d, warnings %v", len(r.Profiles()), r.Warnings())
	}
}

func TestCommandID(t *testing.T) {
	cases := map[string]string{
		"show ip bgp summary":         "show-ip-bgp-summary",
		"diagnose sniffer {if} '{f}'": "diagnose-sniffer-if-f",
		"/system reboot":              "system-reboot",
		"  ":                          "",
	}
	for in, want := range cases {
		if got := commandID(Command{Template: in}); got != want {
			t.Errorf("commandID(%q) = %q, want %q", in, got, want)
		}
	}
	if commandID(Command{ID: "x", Template: "y"}) != "x" {
		t.Error("explicit id ignored")
	}
}

func TestValidationErrorString(t *testing.T) {
	e := &ValidationError{File: "f", Errors: []string{"a", "b"}}
	if e.Error() != "f: a; b" {
		t.Fatal(e.Error())
	}
	if (SchemaError{Path: "/x", Message: "m"}).Error() != "/x: m" {
		t.Fatal("SchemaError")
	}
}

func TestDecodeUnknownKind(t *testing.T) {
	var sc schemas = map[string]*schema{}
	if err := sc.decodeBytes("x", "nope", []byte("a: 1"), new(any)); err == nil {
		t.Fatal("expected error")
	}
	// Strict decoding catches fields that a permissive schema would allow.
	sc = map[string]*schema{"k": {}}
	var m Manifest
	if err := sc.decodeBytes("x", "k", []byte("bogus: 1\n"), &m); err == nil || !strings.Contains(err.Error(), "decode") {
		t.Fatalf("err = %v", err)
	}
}
