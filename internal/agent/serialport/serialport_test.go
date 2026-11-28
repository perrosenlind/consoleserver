package serialport

import (
	"errors"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestValidate(t *testing.T) {
	ok := contracts.DefaultSerialSettings()
	cases := []struct {
		name  string
		mod   func(*contracts.SerialSettings)
		err   bool
		unsup bool
	}{
		{"default", func(*contracts.SerialSettings) {}, false, false},
		{"baud0", func(s *contracts.SerialSettings) { s.Baud = 0 }, true, false},
		{"bits4", func(s *contracts.SerialSettings) { s.DataBits = 4 }, true, false},
		{"bits9", func(s *contracts.SerialSettings) { s.DataBits = 9 }, true, false},
		{"stop3", func(s *contracts.SerialSettings) { s.StopBits = 3 }, true, false},
		{"stop1.5", func(s *contracts.SerialSettings) { s.StopBits = 1.5 }, false, false},
		{"parity", func(s *contracts.SerialSettings) { s.Parity = "x" }, true, false},
		{"mark", func(s *contracts.SerialSettings) { s.Parity = contracts.ParityMark }, false, false},
		{"flow", func(s *contracts.SerialSettings) { s.Flow = "x" }, true, false},
		{"xonxoff", func(s *contracts.SerialSettings) { s.Flow = contracts.FlowXONXOFF }, false, false},
		{"dtrdsr", func(s *contracts.SerialSettings) { s.Flow = contracts.FlowDTRDSR }, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := ok
			c.mod(&s)
			err := validate(s)
			if (err != nil) != c.err {
				t.Fatalf("err=%v", err)
			}
			if c.unsup && !errors.Is(err, ErrUnsupported) {
				t.Fatalf("want ErrUnsupported, got %v", err)
			}
		})
	}
}

func TestLineBits(t *testing.T) {
	const dtr, rts, cts, dsr, car, rng = 1, 2, 4, 8, 16, 32
	l := lineBits(dtr|cts|car, dtr, rts, cts, dsr, car, rng)
	if !l.DTR || l.RTS || !l.CTS || l.DSR || !l.DCD || l.RI {
		t.Fatalf("%+v", l)
	}
	l = lineBits(rts|dsr|rng, dtr, rts, cts, dsr, car, rng)
	if l.DTR || !l.RTS || !l.DSR || !l.RI {
		t.Fatalf("%+v", l)
	}
	cases := []struct {
		in       int
		dtr, rts bool
		want     int
	}{
		{0, true, true, dtr | rts},
		{dtr | rts | cts, false, false, cts},
		{dtr | 64, false, true, rts | 64},
	}
	for _, c := range cases {
		if got := setLineBits(c.in, dtr, rts, c.dtr, c.rts); got != c.want {
			t.Fatalf("setLineBits(%d,%v,%v)=%d want %d", c.in, c.dtr, c.rts, got, c.want)
		}
	}
}
