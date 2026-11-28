package config

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Size is a byte count. In YAML and text it accepts a plain integer (bytes)
// or a number with a binary unit suffix: B, KiB, MiB, GiB (e.g. "256KiB").
type Size int64

// Binary size units.
const (
	B   Size = 1
	KiB Size = 1 << 10
	MiB Size = 1 << 20
	GiB Size = 1 << 30
)

var sizeUnits = []struct {
	suffix string
	mult   Size
}{
	{"GiB", GiB}, {"MiB", MiB}, {"KiB", KiB}, {"B", B},
}

// ParseSize parses a size string such as "1MiB", "512 KiB" or "4096".
func ParseSize(s string) (Size, error) {
	str := strings.TrimSpace(s)
	if str == "" {
		return 0, fmt.Errorf("config: empty size")
	}
	mult := B
	for _, u := range sizeUnits {
		if strings.HasSuffix(str, u.suffix) {
			mult = u.mult
			str = strings.TrimSpace(strings.TrimSuffix(str, u.suffix))
			break
		}
	}
	n, err := strconv.ParseInt(str, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("config: invalid size %q (want e.g. 4096, 256KiB, 1MiB, 2GiB)", s)
	}
	if n > math.MaxInt64/int64(mult) {
		return 0, fmt.Errorf("config: size %q overflows", s)
	}
	return Size(n) * mult, nil
}

// String formats the size using the largest exact binary unit.
func (s Size) String() string {
	for _, u := range sizeUnits {
		if u.mult > B && s != 0 && s%u.mult == 0 {
			return strconv.FormatInt(int64(s/u.mult), 10) + u.suffix
		}
	}
	return strconv.FormatInt(int64(s), 10)
}

// Bytes returns the size as an int.
func (s Size) Bytes() int { return int(s) }

func (s Size) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func (s *Size) UnmarshalText(b []byte) error {
	v, err := ParseSize(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// UnmarshalYAML accepts both YAML integers and strings.
func (s *Size) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("config: line %d: size must be a scalar", n.Line)
	}
	v, err := ParseSize(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*s = v
	return nil
}

// Duration is a time.Duration in Go syntax ("30s", "5m") in YAML and text.
type Duration time.Duration

// ParseDuration parses a Go duration string; negative values are rejected.
func ParseDuration(s string) (time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("config: invalid duration %q (Go syntax, e.g. 30s, 5m)", s)
	}
	if d < 0 {
		return 0, fmt.Errorf("config: negative duration %q", s)
	}
	return d, nil
}

// D returns the value as time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) String() string { return time.Duration(d).String() }

func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := ParseDuration(string(b))
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("config: line %d: duration must be a scalar", n.Line)
	}
	v, err := ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*d = Duration(v)
	return nil
}
