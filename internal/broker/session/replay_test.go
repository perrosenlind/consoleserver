package session

import (
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestReplayRXTail(t *testing.T) {
	rx := func(s string) contracts.Frame { return contracts.Frame{Dir: contracts.DirRX, Data: []byte(s)} }
	tx := func(s string) contracts.Frame { return contracts.Frame{Dir: contracts.DirTX, Data: []byte(s)} }
	collect := func(seed []contracts.Frame) (string, []string) {
		var got strings.Builder
		var ids []string
		replayRXTail("s1", seed, func(id string, d []byte) { ids = append(ids, id); got.Write(d) })
		return got.String(), ids
	}
	if got, ids := collect([]contracts.Frame{rx("login: "), tx("x"), rx("x"), rx("")}); got != "login: x" || len(ids) != 2 || ids[0] != "s1" {
		t.Fatalf("%q %v", got, ids)
	}
	if got, _ := collect(nil); got != "" {
		t.Fatal(got)
	}
	// Bounded: only the last seedRXTail bytes, cutting the first frame.
	big := strings.Repeat("a", seedRXTail)
	got, _ := collect([]contracts.Frame{rx("old"), rx(big[:10] + "B"), rx(big[11:]), rx("tail")})
	if len(got) != seedRXTail || !strings.HasSuffix(got, "tail") || strings.Contains(got, "old") {
		t.Fatalf("len %d", len(got))
	}
}
