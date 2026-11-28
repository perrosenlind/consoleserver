package recovery

import (
	"fmt"
	"os"
	"testing"
	"time"
)

// TestMain lets tests re-execute the test binary as a stand-in for external commands, so no real
// system command is ever run: RECOVERY_TEST_HELPER selects the behaviour.
func TestMain(m *testing.M) {
	switch os.Getenv("RECOVERY_TEST_HELPER") {
	case "ok":
		fmt.Println("out")
		fmt.Fprintln(os.Stderr, "err")
		os.Exit(0)
	case "slow":
		time.Sleep(5 * time.Second)
		os.Exit(0)
	}
	os.Exit(m.Run())
}
