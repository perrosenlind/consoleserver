// Command hello-fingerprinter is an example consoleserver plugin. It
// recognises a fictional "Hello OS" banner and reports vendor/model/serial.
//
// Build:
//
//	GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o plugin.wasm .
package main

import (
	"regexp"
	"strings"

	csd "github.com/perrosenlind/consoleserver/plugins/sdk/go"
)

var (
	reBanner   = regexp.MustCompile(`(?m)^Hello OS v(\S+)`)
	reModel    = regexp.MustCompile(`(?m)^Model:\s*(\S+)`)
	reSerial   = regexp.MustCompile(`(?m)^Serial:\s*(\S+)`)
	reHostname = regexp.MustCompile(`(?m)^(\S+)\s*[#>]\s*$`)
)

func fingerprint(in csd.FingerprintInput) (csd.FingerprintResult, error) {
	m := reBanner.FindStringSubmatch(in.Text)
	if m == nil {
		return csd.FingerprintResult{Matched: false}, nil
	}
	res := csd.FingerprintResult{Matched: true, Confidence: 0.9, Vendor: "hello", Platform: "hello-os", Version: m[1]}
	if mm := reModel.FindStringSubmatch(in.Text); mm != nil {
		res.Model = mm[1]
	}
	if mm := reSerial.FindStringSubmatch(in.Text); mm != nil {
		res.Serial = mm[1]
	}
	if mm := reHostname.FindStringSubmatch(in.Text); mm != nil {
		res.Hostname = strings.TrimSpace(mm[1])
	}
	_ = csd.Log("debug", "fingerprinted", map[string]any{"model": res.Model})
	return res, nil
}

func init() {
	csd.HandleJSON("fingerprint", fingerprint)
}

func main() {}
