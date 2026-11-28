package wire

import (
	"errors"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestTypeNameAndGapLostErrors(t *testing.T) {
	names := map[byte]string{1: "rx", 2: "gap", 3: "port_gone", 4: "port_back", 5: "tx_echo", 9: "unknown(9)"}
	for b, want := range names {
		if TypeName(b) != want {
			t.Errorf("%d: %s", b, TypeName(b))
		}
	}
	if _, err := (Frame{Type: contracts.AgentFrameRX, Payload: make([]byte, 8)}).GapLost(); !errors.Is(err, ErrBadGap) {
		t.Fatal("rx as gap")
	}
	if _, err := (Frame{Type: contracts.AgentFrameGap, Payload: []byte{1}}).GapLost(); !errors.Is(err, ErrBadGap) {
		t.Fatal("short gap")
	}
	if _, err := Encode(Frame{Type: contracts.AgentFrameRX, Payload: make([]byte, MaxPayload+1)}); !errors.Is(err, ErrTooLarge) {
		t.Fatal("oversize encode")
	}
}
