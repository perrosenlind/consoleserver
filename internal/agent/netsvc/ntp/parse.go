package ntp

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

// Tracking is the parsed output of `chronyc -c tracking`.
type Tracking struct {
	RefID          string    `json:"ref_id"`   // hex, e.g. "C0000201"
	RefName        string    `json:"ref_name"` // name or address of the reference
	Stratum        int       `json:"stratum"`
	RefTime        time.Time `json:"ref_time,omitzero"`
	SystemOffset   float64   `json:"system_offset_s"` // seconds
	LastOffset     float64   `json:"last_offset_s"`
	RMSOffset      float64   `json:"rms_offset_s"`
	FrequencyPPM   float64   `json:"frequency_ppm"`
	ResidualPPM    float64   `json:"residual_freq_ppm"`
	SkewPPM        float64   `json:"skew_ppm"`
	RootDelay      float64   `json:"root_delay_s"`
	RootDispersion float64   `json:"root_dispersion_s"`
	UpdateInterval float64   `json:"update_interval_s"`
	Leap           string    `json:"leap"` // Normal, Insert second, Delete second, Not synchronised
	Synced         bool      `json:"synced"`
}

func parseFloats(fields []string, idx []int, dst []*float64) error {
	for i, n := range idx {
		v, err := strconv.ParseFloat(strings.TrimSpace(fields[n]), 64)
		if err != nil {
			return fmt.Errorf("field %d: %w", n, err)
		}
		*dst[i] = v
	}
	return nil
}

func firstRecord(out []byte) ([]string, error) {
	r := csv.NewReader(strings.NewReader(string(out)))
	r.FieldsPerRecord = -1
	rec, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("parse csv: %w", err)
	}
	return rec, nil
}

// ParseTracking parses `chronyc -c tracking`.
func ParseTracking(out []byte) (Tracking, error) {
	f, err := firstRecord(out)
	if err != nil {
		return Tracking{}, err
	}
	if len(f) < 14 {
		return Tracking{}, fmt.Errorf("tracking: expected 14 fields, got %d", len(f))
	}
	t := Tracking{RefID: strings.ToUpper(f[0]), RefName: f[1], Leap: f[13]}
	if t.Stratum, err = strconv.Atoi(f[2]); err != nil {
		return Tracking{}, fmt.Errorf("tracking stratum: %w", err)
	}
	var ref float64
	if err := parseFloats(f, []int{3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
		[]*float64{&ref, &t.SystemOffset, &t.LastOffset, &t.RMSOffset, &t.FrequencyPPM, &t.ResidualPPM, &t.SkewPPM, &t.RootDelay, &t.RootDispersion, &t.UpdateInterval}); err != nil {
		return Tracking{}, fmt.Errorf("tracking: %w", err)
	}
	if ref > 0 {
		sec, frac := math.Modf(ref)
		t.RefTime = time.Unix(int64(sec), int64(frac*1e9)).UTC()
	}
	t.Synced = t.Leap != "Not synchronised" && t.RefID != "00000000" && t.Stratum > 0 && t.Stratum < 16
	return t, nil
}

// Source is one parsed line of `chronyc -c sources`.
type Source struct {
	Mode           string  `json:"mode"`  // server, peer, refclock
	State          string  `json:"state"` // synced, combined, not_combined, unreachable, falseticker, variable
	Name           string  `json:"name"`
	Stratum        int     `json:"stratum"`
	PollLog2       int     `json:"poll_log2"`
	Reach          uint8   `json:"reach"` // reachability register (from octal)
	LastRxSeconds  int64   `json:"last_rx_s"`
	AdjustedOffset float64 `json:"adjusted_offset_s"`
	MeasuredOffset float64 `json:"measured_offset_s"`
	Error          float64 `json:"error_s"`
}

var modeNames = map[string]string{"^": "server", "=": "peer", "#": "refclock"}
var stateNames = map[string]string{"*": "synced", "+": "combined", "-": "not_combined", "?": "unreachable", "x": "falseticker", "~": "variable"}

// ParseSources parses `chronyc -c sources` (one CSV line per source).
func ParseSources(out []byte) ([]Source, error) {
	r := csv.NewReader(strings.NewReader(string(out)))
	r.FieldsPerRecord = -1
	recs, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("parse csv: %w", err)
	}
	srcs := make([]Source, 0, len(recs))
	for i, f := range recs {
		if len(f) < 10 {
			return nil, fmt.Errorf("sources line %d: expected 10 fields, got %d", i+1, len(f))
		}
		s := Source{Mode: modeNames[f[0]], State: stateNames[f[1]], Name: f[2]}
		if s.Mode == "" || s.State == "" {
			return nil, fmt.Errorf("sources line %d: unknown mode/state %q/%q", i+1, f[0], f[1])
		}
		if s.Stratum, err = strconv.Atoi(f[3]); err != nil {
			return nil, fmt.Errorf("sources line %d stratum: %w", i+1, err)
		}
		if s.PollLog2, err = strconv.Atoi(f[4]); err != nil {
			return nil, fmt.Errorf("sources line %d poll: %w", i+1, err)
		}
		reach, err := strconv.ParseUint(f[5], 8, 8)
		if err != nil {
			return nil, fmt.Errorf("sources line %d reach: %w", i+1, err)
		}
		s.Reach = uint8(reach)
		if f[6] != "-" && f[6] != "" {
			if s.LastRxSeconds, err = strconv.ParseInt(f[6], 10, 64); err != nil {
				return nil, fmt.Errorf("sources line %d lastrx: %w", i+1, err)
			}
		} else {
			s.LastRxSeconds = -1
		}
		if err := parseFloats(f, []int{7, 8, 9}, []*float64{&s.AdjustedOffset, &s.MeasuredOffset, &s.Error}); err != nil {
			return nil, fmt.Errorf("sources line %d: %w", i+1, err)
		}
		srcs = append(srcs, s)
	}
	return srcs, nil
}
