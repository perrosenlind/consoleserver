package usb

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

var (
	// ErrUnavailable: the hardware cannot identify this port.
	ErrUnavailable = errors.New("usb: identify unavailable")
	// ErrNotAdapter: identify is only allowed on serial adapters.
	ErrNotAdapter = errors.New("usb: identify refused: not a serial adapter")
	// ErrBusy: an identify is already running on this port.
	ErrBusy = errors.New("usb: identify already in progress")
)

// Identifier blinks an adapter by logically disconnecting its hub port
// (kernel attribute <hub>-port<N>/disable) a few times. Only ports whose
// device is a known serial adapter are allowed; hubs and other devices (e.g.
// the Pi's on-board Ethernet on 1-1.1) are refused, because toggling them
// would cut management connectivity.
type Identifier struct {
	Scanner *Scanner
	// Adapters returns current adapters (to check the target is one).
	Adapters func() []Adapter
	// Period is the on/off half-period (default 1s).
	Period time.Duration
	// WriteFile writes a sysfs attribute (default os.WriteFile). Tests inject
	// a fake; production writes the real kernel attribute.
	WriteFile func(path string, b []byte) error
	// OnStart/OnEnd bracket an identify run (used to suppress instability
	// accounting for the disconnects it causes).
	OnStart, OnEnd func(path string)

	busy syncSet
}

// MaxIdentify bounds an identify run.
const MaxIdentify = 60 * time.Second

// Check returns the disable attribute path for USB path, or an error
// explaining why identify is unavailable.
func (id *Identifier) Check(path string) (string, error) {
	isAdapter := false
	if id.Adapters != nil {
		for _, a := range id.Adapters() {
			if !a.Platform && a.Identity.USBPath == path {
				isAdapter = true
				break
			}
		}
	}
	if !isAdapter {
		return "", fmt.Errorf("%w: %q", ErrNotAdapter, path)
	}
	p, ok := id.Scanner.portDisablePath(path)
	if !ok {
		return "", fmt.Errorf("%w: hub port for %s has no 'disable' attribute (kernel too old or hub driver lacks port control)", ErrUnavailable, path)
	}
	return p, nil
}

// Identify toggles the port for duration (clamped to MaxIdentify) and
// always leaves it enabled. It runs synchronously.
func (id *Identifier) Identify(ctx context.Context, path string, duration time.Duration) error {
	attr, err := id.Check(path)
	if err != nil {
		return err
	}
	if !id.busy.add(path) {
		return ErrBusy
	}
	defer id.busy.remove(path)
	if duration <= 0 {
		duration = 10 * time.Second
	}
	duration = min(duration, MaxIdentify)
	period := id.Period
	if period <= 0 {
		period = time.Second
	}
	write := id.WriteFile
	if write == nil {
		write = func(p string, b []byte) error { return os.WriteFile(p, b, 0) }
	}
	if id.OnStart != nil {
		id.OnStart(path)
	}
	if id.OnEnd != nil {
		defer id.OnEnd(path)
	}
	deadline := time.Now().Add(duration)
	// Always re-enable, even on cancellation or write error.
	defer func() { _ = write(attr, []byte("0")) }()
	t := time.NewTicker(period)
	defer t.Stop()
	on := false
	for time.Now().Before(deadline) {
		on = !on
		v := "0"
		if on {
			v = "1"
		}
		if err := write(attr, []byte(v)); err != nil {
			return fmt.Errorf("usb: identify write %s: %w", attr, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}
