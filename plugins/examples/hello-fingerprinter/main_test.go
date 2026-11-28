package main

import (
	"testing"

	csd "github.com/perrosenlind/consoleserver/plugins/sdk/go"
)

func TestFingerprint(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want csd.FingerprintResult
	}{
		{"no_match", "Cisco IOS", csd.FingerprintResult{}},
		{"banner_only", "Hello OS v1.0\n", csd.FingerprintResult{Matched: true, Confidence: 0.9, Vendor: "hello", Platform: "hello-os", Version: "1.0"}},
		{"full", "Hello OS v2.4.1\nModel: HX-100\nSerial: FT000001\nlab-a# \n",
			csd.FingerprintResult{Matched: true, Confidence: 0.9, Vendor: "hello", Platform: "hello-os", Version: "2.4.1",
				Model: "HX-100", Serial: "FT000001", Hostname: "lab-a"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := fingerprint(csd.FingerprintInput{Text: c.in})
			if err != nil || got != c.want {
				t.Fatalf("%+v %v", got, err)
			}
		})
	}
	if fns := csd.Functions(); len(fns) != 1 || fns[0] != "fingerprint" {
		t.Fatal(fns)
	}
	main()
}
