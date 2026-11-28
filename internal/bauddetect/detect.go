package bauddetect

import (
	"context"
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Port is the serial port under test.
//
// CALLER RESPONSIBILITY: changing physical settings requires the session's
// configuration lock (§10, doc 10 "Baud detection | yes"). Detect does not
// take the lock; the caller must hold it (and heartbeat it) for the whole
// run, e.g. through BrokerOpener.
type Port interface {
	// ApplySettings changes the line settings. Implementations should
	// discard input buffered at the old rate.
	ApplySettings(contracts.SerialSettings) error
	// Read returns the bytes received during d (or until ctx is done).
	Read(ctx context.Context, d time.Duration) []byte
}

// Prober is optionally implemented by a Port that can send a single CR.
type Prober interface {
	SendCR() error
}

// DefaultRates are the §7 candidates.
var DefaultRates = []int{9600, 19200, 38400, 57600, 115200}

// SupportedRates are the rates a caller may request.
var SupportedRates = []int{1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600}

// Options controls Detect. Zero fields take defaults.
type Options struct {
	Rates  []int         // candidates (default DefaultRates)
	Listen time.Duration // passive listen window per rate (default 1.5s)
	Settle time.Duration // input discarded after each change (default 100ms)
	// AllowProbe permits sending a single CR at a rate whose passive sample
	// is short (fewer than ProbeBelow bytes). Default false.
	//
	// A CR is input to the device: it can confirm a pending prompt or menu
	// choice, submit a half-typed command, or stop a bootloader's autoboot
	// countdown. Only enable it when that is acceptable.
	AllowProbe bool
	ProbeBelow int     // default 16 bytes
	Threshold  float64 // minimum score to recommend (default 0.6)
	Margin     float64 // minimum lead over the runner-up (default 0.15)
	MaxSample  int     // bytes kept per rate (default 4096)
	// ApplyRecommended leaves the port at the recommended setting instead
	// of restoring the original one (used when the user accepts up front).
	// Without a recommendation the original is always restored.
	ApplyRecommended bool
}

// Limits on Options.
const (
	MaxRates  = 12
	MinListen = 100 * time.Millisecond
	MaxListen = 10 * time.Second
)

func (o Options) withDefaults() (Options, error) {
	if len(o.Rates) == 0 {
		o.Rates = DefaultRates
	}
	if len(o.Rates) > MaxRates {
		return o, contracts.Errf(contracts.ErrInvalid, "too many candidate rates")
	}
	seen := map[int]bool{}
	for _, r := range o.Rates {
		if !slices.Contains(SupportedRates, r) {
			return o, contracts.Errf(contracts.ErrInvalid, "unsupported baud rate")
		}
		if seen[r] {
			return o, contracts.Errf(contracts.ErrInvalid, "duplicate baud rate")
		}
		seen[r] = true
	}
	if o.Listen == 0 {
		o.Listen = 1500 * time.Millisecond
	}
	if o.Listen < MinListen || o.Listen > MaxListen {
		return o, contracts.Errf(contracts.ErrInvalid, "listen window out of range (100ms..10s)")
	}
	if o.Settle < 0 || o.Settle > time.Second {
		return o, contracts.Errf(contracts.ErrInvalid, "settle out of range (0..1s)")
	}
	if o.Settle == 0 {
		o.Settle = 100 * time.Millisecond
	}
	if o.ProbeBelow <= 0 {
		o.ProbeBelow = 16
	}
	if o.Threshold == 0 {
		o.Threshold = 0.6
	}
	if o.Margin == 0 {
		o.Margin = 0.15
	}
	if o.Threshold < 0 || o.Threshold > 1 || o.Margin < 0 || o.Margin > 1 {
		return o, contracts.Errf(contracts.ErrInvalid, "threshold and margin must be within 0..1")
	}
	if o.MaxSample <= 0 {
		o.MaxSample = 4096
	}
	return o, nil
}

// MaxDuration is the worst-case run time for o (used to bound requests).
func (o Options) MaxDuration() time.Duration {
	o, err := o.withDefaults()
	if err != nil {
		return 0
	}
	per := o.Settle + o.Listen
	if o.AllowProbe {
		per += o.Listen
	}
	return time.Duration(len(o.Rates)) * per
}

// Candidate is the outcome for one rate.
type Candidate struct {
	Baud      int       `json:"baud"`
	Score     float64   `json:"score"`
	Bytes     int       `json:"bytes"`
	Preview   string    `json:"preview"` // sanitized, printable ASCII only
	Probed    bool      `json:"probed"`  // a CR was sent at this rate
	Breakdown Breakdown `json:"breakdown"`
	Error     string    `json:"error,omitempty"`
}

// Recommendation reasons when Recommended is nil.
const (
	ReasonSilent    = "silent"    // no data at any rate
	ReasonLowScore  = "low_score" // best score below threshold
	ReasonAmbiguous = "ambiguous" // runner-up too close
	ReasonCanceled  = "canceled"
)

// Result is the outcome of Detect.
type Result struct {
	Candidates  []Candidate               `json:"candidates"` // ranked, best first
	Recommended *contracts.SerialSettings `json:"recommended,omitempty"`
	Reason      string                    `json:"reason,omitempty"`
	Original    contracts.SerialSettings  `json:"original"`
	Restored    bool                      `json:"restored"` // port is back at Original
	Applied     bool                      `json:"applied"`  // port left at Recommended
	DurationMS  int64                     `json:"duration_ms"`
}

// restoreTimeout bounds the final restore, which runs even after cancellation.
const restoreTimeout = 5 * time.Second

// Detect tries each candidate rate on port (keeping data bits, parity, stop
// bits and flow from original), scores what it receives and ranks the
// rates. On every exit (success, failure or cancellation) the port is set
// back to original, unless ApplyRecommended is set and a rate was
// recommended. The caller must hold the configuration lock (see Port).
//
// A failure to apply one rate is recorded on its candidate and the run
// continues. Cancellation returns the partial result with ctx.Err(). A
// failed restore is returned as an error together with the result.
func Detect(ctx context.Context, port Port, original contracts.SerialSettings, o Options) (Result, error) {
	start := time.Now()
	res := Result{Candidates: []Candidate{}, Original: original}
	o, err := o.withDefaults()
	if err != nil {
		return res, err
	}
	if original.Baud <= 0 {
		return res, contracts.Errf(contracts.ErrInvalid, "original settings required")
	}
	prober, canProbe := port.(Prober)
	var runErr error
	for _, rate := range o.Rates {
		if err := ctx.Err(); err != nil {
			runErr = err
			break
		}
		c := Candidate{Baud: rate}
		s := original
		s.Baud = rate
		if err := port.ApplySettings(s); err != nil {
			c.Error = "apply settings: " + err.Error()
			res.Candidates = append(res.Candidates, c)
			continue
		}
		if o.Settle > 0 {
			_ = port.Read(ctx, o.Settle) // discard bytes in flight at the switch
		}
		sample := port.Read(ctx, o.Listen)
		if o.AllowProbe && canProbe && len(sample) < o.ProbeBelow && ctx.Err() == nil {
			if err := prober.SendCR(); err != nil {
				c.Error = "probe: " + err.Error()
			} else {
				c.Probed = true
				sample = append(sample, port.Read(ctx, o.Listen)...)
			}
		}
		if len(sample) > o.MaxSample {
			sample = sample[:o.MaxSample]
		}
		c.Score, c.Breakdown = Score(sample)
		c.Bytes = len(sample)
		c.Preview = Preview(sample, 160)
		res.Candidates = append(res.Candidates, c)
		if err := ctx.Err(); err != nil {
			runErr = err
			break
		}
	}
	rank(res.Candidates)
	if runErr == nil {
		res.Recommended, res.Reason = recommend(res.Candidates, original, o)
	} else {
		res.Reason = ReasonCanceled
	}

	final := original
	if res.Recommended != nil && o.ApplyRecommended {
		final = *res.Recommended
	}
	// Restore under a fresh, bounded context-free call: Port.ApplySettings
	// takes no context, so implementations must not tie it to ctx.
	if err := port.ApplySettings(final); err != nil {
		res.DurationMS = time.Since(start).Milliseconds()
		return res, errors.Join(runErr, contracts.Errf(contracts.ErrInternal, "restore settings failed: "+err.Error()))
	}
	if final == original {
		res.Restored = true
	} else {
		res.Applied = true
	}
	res.DurationMS = time.Since(start).Milliseconds()
	return res, runErr
}

func rank(c []Candidate) {
	sort.SliceStable(c, func(i, j int) bool {
		if c[i].Score != c[j].Score {
			return c[i].Score > c[j].Score
		}
		return c[i].Baud < c[j].Baud
	})
}

func recommend(c []Candidate, original contracts.SerialSettings, o Options) (*contracts.SerialSettings, string) {
	total := 0
	for _, x := range c {
		total += x.Bytes
	}
	if total == 0 {
		return nil, ReasonSilent
	}
	best := c[0]
	if best.Score < o.Threshold {
		return nil, ReasonLowScore
	}
	if len(c) > 1 && best.Score-c[1].Score < o.Margin {
		return nil, ReasonAmbiguous
	}
	s := original
	s.Baud = best.Baud
	return &s, ""
}
