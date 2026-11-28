//go:build !linux && !darwin

package serialport

import "github.com/perrosenlind/consoleserver/internal/contracts"

// Open is not supported on this platform.
func Open(path string, s contracts.SerialSettings) (Port, error) {
	if err := validate(s); err != nil {
		return nil, err
	}
	return nil, ErrUnsupported
}
