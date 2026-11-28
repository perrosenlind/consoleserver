package usb

import (
	"sync"
	"time"
)

// Instability detects repeated disconnects per adapter key and per hub port
// within a sliding window.
type Instability struct {
	Window    time.Duration // default 10m
	Threshold int           // disconnects within Window to flag (default 3)
	// MaxTracked bounds the number of tracked subjects (default 4096).
	MaxTracked int

	mu       sync.Mutex
	hist     map[string][]time.Time // subject -> recent disconnect times
	unstable map[string]bool
}

// Subject prefixes.
const (
	SubjectAdapter = "adapter:"
	SubjectPort    = "port:"
)

func (d *Instability) init() {
	if d.hist == nil {
		d.hist = map[string][]time.Time{}
		d.unstable = map[string]bool{}
	}
	if d.Window <= 0 {
		d.Window = 10 * time.Minute
	}
	if d.Threshold <= 0 {
		d.Threshold = 3
	}
	if d.MaxTracked <= 0 {
		d.MaxTracked = 4096
	}
}

// Record registers one disconnect of an adapter at a hub port (either may be
// empty) and returns subjects that just became unstable ("adapter:<key>",
// "port:<path>").
func (d *Instability) Record(adapterKey, portPath string, at time.Time) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	var newly []string
	for _, s := range []string{subj(SubjectAdapter, adapterKey), subj(SubjectPort, portPath)} {
		if s == "" {
			continue
		}
		if _, ok := d.hist[s]; !ok && len(d.hist) >= d.MaxTracked {
			d.pruneLocked(at)
			if len(d.hist) >= d.MaxTracked {
				continue
			}
		}
		h := trim(append(d.hist[s], at), at, d.Window)
		if len(h) > d.Threshold*2 {
			h = h[len(h)-d.Threshold*2:]
		}
		d.hist[s] = h
		if len(h) >= d.Threshold && !d.unstable[s] {
			d.unstable[s] = true
			newly = append(newly, s)
		}
	}
	return newly
}

func subj(prefix, v string) string {
	if v == "" {
		return ""
	}
	return prefix + v
}

func trim(h []time.Time, now time.Time, w time.Duration) []time.Time {
	i := 0
	for i < len(h) && now.Sub(h[i]) > w {
		i++
	}
	return h[i:]
}

func (d *Instability) pruneLocked(now time.Time) {
	for s, h := range d.hist {
		h = trim(h, now, d.Window)
		if len(h) == 0 {
			delete(d.hist, s)
			delete(d.unstable, s)
		} else {
			d.hist[s] = h
		}
	}
}

// Sweep expires old history and returns subjects that became stable again.
func (d *Instability) Sweep(now time.Time) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	var stable []string
	for s, h := range d.hist {
		h = trim(h, now, d.Window)
		d.hist[s] = h
		if d.unstable[s] && len(h) < d.Threshold {
			delete(d.unstable, s)
			stable = append(stable, s)
		}
		if len(h) == 0 {
			delete(d.hist, s)
		}
	}
	return stable
}

// Unstable reports whether subject (with prefix) is currently flagged.
func (d *Instability) Unstable(subject string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.unstable[subject]
}

// UnstableAdapter reports whether adapter key is flagged.
func (d *Instability) UnstableAdapter(key string) bool { return d.Unstable(SubjectAdapter + key) }

// UnstablePort reports whether hub port path is flagged.
func (d *Instability) UnstablePort(path string) bool { return d.Unstable(SubjectPort + path) }
