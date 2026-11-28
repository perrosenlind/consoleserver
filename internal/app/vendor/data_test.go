package vendor

import (
	"encoding/json"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"

	vendorprofiles "github.com/perrosenlind/consoleserver/vendor-profiles"
)

var (
	builtinOnce sync.Once
	builtinReg  *Registry
	builtinErr  error
)

// builtin loads the embedded registry once per test binary.
func builtin(t testing.TB) *Registry {
	t.Helper()
	builtinOnce.Do(func() { builtinReg, builtinErr = Load(Options{}) })
	if builtinErr != nil {
		t.Fatalf("load builtin: %v", builtinErr)
	}
	return builtinReg
}

// requiredVendors are the vendor families of §22.
var requiredVendors = map[string][]string{
	"fortinet": {"fortigate", "fortiswitch", "fortiap"},
	"cisco":    {"ios", "iosxe", "nxos", "asa"},
	"juniper":  {"junos"},
	"aruba":    {"aoscx", "procurve", "comware"},
	"paloalto": {"panos"},
	"arista":   {"eos"},
	"mikrotik": {"routeros"},
	"extreme":  {"exos", "voss"},
	"huawei":   {"vrp"},
	"dell":     {"os10", "os9"},
}

// majorVendors need at least 40 library commands, others 20.
var majorVendors = map[string]bool{"fortinet": true, "cisco": true, "juniper": true, "arista": true, "paloalto": true}

func TestBuiltinVendorsComplete(t *testing.T) {
	r := builtin(t)
	if len(r.Warnings()) != 0 {
		t.Fatalf("unexpected warnings: %v", r.Warnings())
	}
	for v, plats := range requiredVendors {
		p, ok := r.Get(v)
		if !ok {
			t.Errorf("vendor %s missing", v)
			continue
		}
		for _, pl := range plats {
			if !p.HasPlatform(pl) {
				t.Errorf("%s: platform %s missing", v, pl)
			}
		}
		want := 20
		if majorVendors[v] {
			want = 40
		}
		if n := len(p.CLI.Commands); n < want {
			t.Errorf("%s: %d commands, want >= %d", v, n, want)
		}
		if len(p.Risk.Risk) == 0 || len(p.Risk.Redaction) == 0 {
			t.Errorf("%s: needs risk and redaction rules", v)
		}
		if len(p.Highlight.Rules) == 0 {
			t.Errorf("%s: needs highlight rules", v)
		}
		for _, pl := range plats {
			if _, ok := r.CaptureProcedure(v, pl); !ok {
				t.Errorf("%s/%s: no capture procedure", v, pl)
			}
		}
		hasPassive := false
		for _, pr := range p.Fingerprint.Probes {
			hasPassive = hasPassive || pr.Kind == ProbePassive
		}
		if !hasPassive {
			t.Errorf("%s: needs a passive probe", v)
		}
	}
}

// TestSchemaValidatesEveryFile validates every embedded YAML file against its
// JSON Schema directly (independent of Load).
func TestSchemaValidatesEveryFile(t *testing.T) {
	sc, err := loadSchemas(vendorprofiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	err = fs.WalkDir(vendorprofiles.FS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yaml") {
			return err
		}
		kind := path.Base(p)
		if _, ok := sc[kind]; !ok {
			t.Errorf("%s: unknown file kind", p)
			return nil
		}
		b, _ := fs.ReadFile(vendorprofiles.FS, p)
		var v any
		if err := yaml.Unmarshal(b, &v); err != nil {
			t.Errorf("%s: %v", p, err)
			return nil
		}
		for _, e := range sc[kind].validate(v) {
			t.Errorf("%s: %v", p, e)
		}
		n++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 1+1+5*len(requiredVendors) {
		t.Errorf("validated only %d files", n)
	}
}

// TestSchemaMatchesStructs guards against drift between JSON Schema property
// names and Go yaml tags.
func TestSchemaMatchesStructs(t *testing.T) {
	sc, err := loadSchemas(vendorprofiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		kind string
		typ  reflect.Type
		sub  func(*schema) *schema
	}{
		{FileProfile, reflect.TypeOf(Profile{}), nil},
		{FileProfile, reflect.TypeOf(MatchRule{}), func(s *schema) *schema { return s.Defs["matchRule"] }},
		{FileProfile, reflect.TypeOf(Probe{}), func(s *schema) *schema { return s.Defs["probe"] }},
		{FileProfile, reflect.TypeOf(FingerprintSpec{}), func(s *schema) *schema { return s.Properties["fingerprint"] }},
		{FileCLI, reflect.TypeOf(CLILibrary{}), nil},
		{FileCLI, reflect.TypeOf(Command{}), func(s *schema) *schema { return s.Properties["commands"].Items }},
		{FileRisk, reflect.TypeOf(RiskSpec{}), nil},
		{FileRisk, reflect.TypeOf(RiskDef{}), func(s *schema) *schema { return s.Properties["risk"].Items }},
		{FileRisk, reflect.TypeOf(RedactionDef{}), func(s *schema) *schema { return s.Properties["redaction"].Items }},
		{FileHighlight, reflect.TypeOf(HighlightRule{}), func(s *schema) *schema { return s.Defs["rule"] }},
		{FileCapture, reflect.TypeOf(CaptureProcedure{}), func(s *schema) *schema { return s.Properties["procedures"].Items }},
		{FileCapture, reflect.TypeOf(Deploy{}), func(s *schema) *schema { return s.Properties["procedures"].Items.Properties["deploy"] }},
		{FileManifest, reflect.TypeOf(Manifest{}), nil},
		{FileCommon, reflect.TypeOf(Common{}), nil},
	}
	for _, c := range cases {
		s := sc[c.kind]
		if c.sub != nil {
			s = c.sub(s)
		}
		var tags []string
		for i := 0; i < c.typ.NumField(); i++ {
			tag := strings.Split(c.typ.Field(i).Tag.Get("yaml"), ",")[0]
			if tag != "" && tag != "-" {
				tags = append(tags, tag)
			}
		}
		var props []string
		for k := range s.Properties {
			props = append(props, k)
		}
		sort.Strings(tags)
		sort.Strings(props)
		if !reflect.DeepEqual(tags, props) {
			t.Errorf("%s %s: yaml tags %v != schema properties %v", c.kind, c.typ.Name(), tags, props)
		}
	}
}

type fixtureWant struct {
	Vendor        string            `json:"vendor"`
	Platform      string            `json:"platform"`
	MinConfidence float64           `json:"min_confidence"`
	MaxConfidence float64           `json:"max_confidence"` // negative fixtures (vendor "")
	Fields        map[string]string `json:"fields"`
}

type fixture struct {
	name string
	text string
	want fixtureWant
}

func loadFixtures(t *testing.T) []fixture {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", "fingerprint", "*", "*.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var out []fixture
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		jb, err := os.ReadFile(strings.TrimSuffix(f, ".txt") + ".json")
		if err != nil {
			t.Fatalf("%s: missing expectation: %v", f, err)
		}
		var w fixtureWant
		if err := json.Unmarshal(jb, &w); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		out = append(out, fixture{name: filepath.ToSlash(f), text: string(b), want: w})
	}
	return out
}

// TestFingerprintFixtures runs every fixture through the whole rule set
// (cross-vendor), so false positives of other vendors show up as failures.
func TestFingerprintFixtures(t *testing.T) {
	r := builtin(t)
	fx := loadFixtures(t)
	perVendor := map[string]int{}
	perPlatform := map[string]int{}
	for _, f := range fx {
		t.Run(f.name, func(t *testing.T) {
			res := r.Fingerprint(f.text)
			checkResult(t, res, f.want)

			// Streaming one byte at a time must give the same result.
			s := r.NewStream(StreamOptions{})
			for i := 0; i < len(f.text); i++ {
				_, _ = s.Write([]byte{f.text[i]})
			}
			if got := s.Result(); !reflect.DeepEqual(got, res) {
				t.Errorf("byte-wise stream differs:\n got %+v\nwant %+v", got, res)
			}
		})
		perVendor[f.want.Vendor]++
		perPlatform[f.want.Vendor+"/"+f.want.Platform]++
	}
	for v, plats := range requiredVendors {
		if perVendor[v] == 0 {
			t.Errorf("no fingerprint fixture for vendor %s", v)
		}
		for _, pl := range plats {
			if perPlatform[v+"/"+pl] == 0 {
				t.Errorf("no fingerprint fixture for %s/%s", v, pl)
			}
		}
	}
}

func checkResult(t *testing.T, res FingerprintResult, w fixtureWant) {
	t.Helper()
	if w.Vendor == "" {
		// Negative fixture: no vendor may reach an applicable confidence.
		if res.Confidence >= w.MaxConfidence {
			t.Fatalf("non-vendor output fingerprinted as %s (%.3f, candidates %+v)", res.Vendor, res.Confidence, res.Candidates)
		}
		return
	}
	if res.Vendor != w.Vendor {
		t.Fatalf("vendor = %q, want %q (candidates %+v)", res.Vendor, w.Vendor, res.Candidates)
	}
	if res.Platform != w.Platform {
		t.Errorf("platform = %q, want %q (conf %.3f)", res.Platform, w.Platform, res.PlatformConfidence)
	}
	if res.Confidence < w.MinConfidence {
		t.Errorf("confidence %.3f < %.3f", res.Confidence, w.MinConfidence)
	}
	for k, v := range w.Fields {
		if got := res.Fields[k].Value; got != v {
			t.Errorf("field %s = %q, want %q (rule %s)", k, got, v, res.Fields[k].Rule)
		}
	}
}

// TestFixturesAreFake enforces the public-repo rule: addresses in fixtures
// must come from documentation ranges (RFC 5737 / RFC 7042 MAC 00-00-5E-00-53-xx).
func TestFixturesAreFake(t *testing.T) {
	ipRe := regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	addrCtx := regexp.MustCompile(`(?i)(address|\bip\b|inet|gateway|server|host|route|neighbor|peer|next-hop|via)`)
	macRe := regexp.MustCompile(`(?i)\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b|\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b|\b[0-9a-f]{6}-[0-9a-f]{6}\b`)
	hex := func(s string) string {
		return strings.ToLower(strings.NewReplacer(":", "", "-", "", ".", "").Replace(s))
	}
	for _, f := range loadFixtures(t) {
		for _, line := range strings.Split(f.text, "\n") {
			if addrCtx.MatchString(line) {
				for _, ip := range ipRe.FindAllString(line, -1) {
					if !strings.HasPrefix(ip, "192.0.2.") && !strings.HasPrefix(ip, "198.51.100.") && !strings.HasPrefix(ip, "203.0.113.") &&
						!strings.HasPrefix(ip, "255.") && !strings.HasPrefix(ip, "0.") && !strings.HasPrefix(ip, "127.") {
						t.Errorf("%s: non-documentation IP %s in %q", f.name, ip, line)
					}
				}
			}
			for _, mac := range macRe.FindAllString(line, -1) {
				if !strings.HasPrefix(hex(mac), "00005e0053") {
					t.Errorf("%s: non-documentation MAC %s", f.name, mac)
				}
			}
		}
	}
}
