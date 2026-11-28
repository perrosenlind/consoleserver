package acme

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestMain lets tests re-execute the test binary as a fake DNS hook (ACME_TEST_HELPER), so no
// real system command is run.
func TestMain(m *testing.M) {
	switch os.Getenv("ACME_TEST_HELPER") {
	case "ok":
		os.Exit(0)
	case "fail":
		fmt.Println(strings.Repeat("x", 600))
		os.Exit(3)
	}
	os.Exit(m.Run())
}
