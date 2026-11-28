package bauddetect

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var orig = contracts.SerialSettings{Baud: 9600, DataBits: 8, Parity: contracts.ParityNone, StopBits: 1, Flow: contracts.FlowNone}

func fast(o Options) Options {
	if o.Listen == 0 {
		o.Listen = MinListen
	}
	return o
}

func TestDetectRecommendsTrueRate(t *testing.T) {
	for _, mode := range feModes {
		testDetectRecommends(t, mode)
	}
}

func testDetectRecommends(t *testing.T, mode feMode) {
	for _, trueBaud := range DefaultRates {
		p := &simPort{trueBaud: trueBaud, text: bootText, cur: orig, mode: mode}
		res, err := Detect(context.Background(), p, orig, fast(Options{}))
		if err != nil {
			t.Fatal(err)
		}
		if res.Recommended == nil || res.Recommended.Baud != trueBaud {
			t.Fatalf("%s true %d: recommended %+v reason %q cands %+v", mode, trueBaud, res.Recommended, res.Reason, res.Candidates)
		}
		want := orig
		want.Baud = trueBaud
		if *res.Recommended != want {
			t.Fatalf("recommended keeps framing: %+v", res.Recommended)
		}
		if res.Candidates[0].Baud != trueBaud || len(res.Candidates) != 5 || res.Candidates[0].Bytes == 0 {
			t.Fatalf("ranking = %+v", res.Candidates)
		}
		if !strings.Contains(res.Candidates[0].Preview, "U-Boot 2026.01") {
			t.Fatalf("preview = %q", res.Candidates[0].Preview)
		}
		if !res.Restored || res.Applied || p.cur != orig {
			t.Fatalf("not restored: %+v cur %+v", res, p.cur)
		}
		if res.Candidates[0].Probed || p.probes != 0 {
			t.Fatal("probed without permission")
		}
	}
}

func TestDetectCustomRates(t *testing.T) {
	rates := []int{2400, 4800, 9600, 230400}
	p := &simPort{trueBaud: 230400, text: bootText, cur: orig}
	res, err := Detect(context.Background(), p, orig, fast(Options{Rates: rates}))
	if err != nil || res.Recommended == nil || res.Recommended.Baud != 230400 || len(res.Candidates) != 4 {
		t.Fatalf("res = %+v %v", res, err)
	}
	// The rates were tried in order, then the original restored.
	var applied []int
	for _, s := range p.applied {
		applied = append(applied, s.Baud)
	}
	if want := []int{2400, 4800, 9600, 230400, 9600}; !equalInts(applied, want) {
		t.Fatalf("applied = %v", applied)
	}
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestDetectApplyRecommended(t *testing.T) {
	p := &simPort{trueBaud: 115200, text: bootText, cur: orig}
	res, err := Detect(context.Background(), p, orig, fast(Options{ApplyRecommended: true}))
	if err != nil || !res.Applied || res.Restored || p.cur.Baud != 115200 {
		t.Fatalf("apply = %+v %v cur %+v", res, err, p.cur)
	}
	// Without a recommendation the original is restored even with ApplyRecommended.
	p = &simPort{trueBaud: 115200, cur: orig}
	res, _ = Detect(context.Background(), p, orig, fast(Options{ApplyRecommended: true}))
	if res.Recommended != nil || !res.Restored || p.cur != orig {
		t.Fatalf("silent apply = %+v", res)
	}
}

func TestDetectSilentAndProbe(t *testing.T) {
	// A silent device: no recommendation, no probe by default.
	p := &simPort{trueBaud: 38400, cur: orig}
	res, err := Detect(context.Background(), p, orig, fast(Options{}))
	if err != nil || res.Recommended != nil || res.Reason != ReasonSilent || p.probes != 0 {
		t.Fatalf("silent = %+v %v", res, err)
	}
	// With allow_probe a single CR per rate elicits the prompt.
	for _, mode := range feModes {
		p = &simPort{trueBaud: 38400, cur: orig, mode: mode}
		res, err = Detect(context.Background(), p, orig, fast(Options{AllowProbe: true}))
		if err != nil || res.Recommended == nil || res.Recommended.Baud != 38400 {
			t.Fatalf("%s probe = %+v %v", mode, res, err)
		}
	}
	if p.probes != 5 || !res.Candidates[0].Probed {
		t.Fatalf("probes = %d %+v", p.probes, res.Candidates[0])
	}
	// No probe when the passive sample is already long enough.
	p = &simPort{trueBaud: 38400, text: bootText, cur: orig}
	Detect(context.Background(), p, orig, fast(Options{AllowProbe: true, Rates: []int{38400}}))
	if p.probes != 0 {
		t.Fatalf("probed a chatty device: %d", p.probes)
	}
	// A Port without SendCR is never probed.
	p = &simPort{trueBaud: 38400, cur: orig}
	res, _ = Detect(context.Background(), passivePort{p}, orig, fast(Options{AllowProbe: true}))
	if p.probes != 0 || res.Reason != ReasonSilent {
		t.Fatalf("passive port probed: %d", p.probes)
	}
	// A probe error is recorded.
	p = &simPort{trueBaud: 38400, cur: orig, probeErr: errors.New("tx denied")}
	res, _ = Detect(context.Background(), p, orig, fast(Options{AllowProbe: true, Rates: []int{9600}}))
	if !strings.Contains(res.Candidates[0].Error, "tx denied") || res.Candidates[0].Probed {
		t.Fatalf("probe error = %+v", res.Candidates[0])
	}
}

func TestDetectReasons(t *testing.T) {
	// Low score: everything garbled (true rate not among candidates).
	p := &simPort{trueBaud: 230400, text: bootText, cur: orig}
	res, _ := Detect(context.Background(), p, orig, fast(Options{Rates: []int{2400, 4800}}))
	if res.Recommended != nil || res.Reason != ReasonLowScore {
		t.Fatalf("low = %+v", res)
	}
	// Ambiguous: a single-candidate run can't be ambiguous, but two near-equal can.
	c := []Candidate{{Baud: 9600, Score: 0.9, Bytes: 10}, {Baud: 19200, Score: 0.85, Bytes: 10}}
	if s, r := recommend(c, orig, Options{Threshold: 0.6, Margin: 0.15}); s != nil || r != ReasonAmbiguous {
		t.Fatalf("ambiguous = %v %q", s, r)
	}
	if s, r := recommend(c[:1], orig, Options{Threshold: 0.6, Margin: 0.15}); s == nil || r != "" {
		t.Fatalf("single = %v %q", s, r)
	}
	// Ties rank by lower baud.
	c = []Candidate{{Baud: 19200, Score: 0.5}, {Baud: 9600, Score: 0.5}}
	rank(c)
	if c[0].Baud != 9600 {
		t.Fatalf("tie = %+v", c)
	}
}

func TestDetectApplyErrors(t *testing.T) {
	p := &simPort{trueBaud: 57600, text: bootText, cur: orig, failRates: map[int]bool{19200: true}}
	res, err := Detect(context.Background(), p, orig, fast(Options{}))
	if err != nil || res.Recommended == nil || res.Recommended.Baud != 57600 {
		t.Fatalf("partial failure = %+v %v", res, err)
	}
	var failed *Candidate
	for i := range res.Candidates {
		if res.Candidates[i].Baud == 19200 {
			failed = &res.Candidates[i]
		}
	}
	if failed == nil || !strings.Contains(failed.Error, "apply settings") || failed.Score != 0 {
		t.Fatalf("failed candidate = %+v", failed)
	}
	// Restore failure is an error.
	p = &simPort{trueBaud: 57600, text: bootText, cur: orig, failAll: true}
	res, err = Detect(context.Background(), p, orig, fast(Options{}))
	if err == nil || !strings.Contains(err.Error(), "restore") || res.Restored {
		t.Fatalf("restore failure = %+v %v", res, err)
	}
}

func TestDetectCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	p := &simPort{trueBaud: 115200, text: bootText, cur: orig}
	reads := 0
	p.onRead = func() {
		reads++
		if reads == 3 { // during the second rate
			cancel()
		}
	}
	res, err := Detect(ctx, p, orig, fast(Options{ApplyRecommended: true}))
	if !errors.Is(err, context.Canceled) || res.Reason != ReasonCanceled || res.Recommended != nil {
		t.Fatalf("cancel = %+v %v", res, err)
	}
	if !res.Restored || p.cur != orig || len(res.Candidates) != 2 {
		t.Fatalf("not restored after cancel: %+v cur %+v", res, p.cur)
	}
	// Already-canceled context: nothing tried, still restored.
	p = &simPort{trueBaud: 115200, text: bootText, cur: orig}
	res, err = Detect(ctx, p, orig, fast(Options{}))
	if !errors.Is(err, context.Canceled) || len(res.Candidates) != 0 || len(p.applied) != 1 || !res.Restored {
		t.Fatalf("pre-canceled = %+v %v %v", res, err, p.applied)
	}
}

func TestDetectValidation(t *testing.T) {
	p := &simPort{cur: orig}
	bad := []Options{
		{Rates: []int{1234}},
		{Rates: []int{9600, 9600}},
		{Rates: make([]int, 13)},
		{Listen: time.Millisecond},
		{Listen: time.Minute},
		{Settle: -1},
		{Settle: 2 * time.Second},
		{Threshold: 2},
		{Margin: -0.5},
	}
	for _, o := range bad {
		if _, err := Detect(context.Background(), p, orig, o); err == nil {
			t.Errorf("accepted %+v", o)
		}
		if o.MaxDuration() != 0 {
			t.Errorf("MaxDuration of invalid %+v", o)
		}
	}
	if _, err := Detect(context.Background(), p, contracts.SerialSettings{}, Options{}); err == nil {
		t.Fatal("zero original accepted")
	}
	if len(p.applied) != 0 {
		t.Fatalf("validation touched the port: %v", p.applied)
	}
	if d := (Options{}).MaxDuration(); d != 5*1600*time.Millisecond {
		t.Fatalf("default MaxDuration = %v", d)
	}
	if d := (Options{AllowProbe: true, Rates: []int{9600}, Listen: time.Second, Settle: time.Millisecond}).MaxDuration(); d != 2001*time.Millisecond {
		t.Fatalf("probe MaxDuration = %v", d)
	}
}

func TestDetectMaxSample(t *testing.T) {
	p := &simPort{trueBaud: 9600, text: strings.Repeat(bootText, 10), cur: orig}
	res, _ := Detect(context.Background(), p, orig, fast(Options{Rates: []int{9600}, MaxSample: 100}))
	if res.Candidates[0].Bytes != 100 {
		t.Fatalf("bytes = %d", res.Candidates[0].Bytes)
	}
}
