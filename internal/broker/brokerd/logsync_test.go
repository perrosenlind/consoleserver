package brokerd

import (
	"io"
	"testing"
	"time"
)

func TestParseLogSyncInterval(t *testing.T) {
	for v, want := range map[string]time.Duration{"": 0, "off": -1, "2s": 2 * time.Second} {
		yaml := ""
		if v != "" {
			yaml = "broker:\n  log_sync_interval: \"" + v + "\"\n"
		}
		cfg, _ := env(t, yaml)
		s, err := Parse([]string{"--config", cfg}, io.Discard)
		if err != nil || s.LogSync != want {
			t.Fatalf("%q: %v %v", v, s, err)
		}
	}
	for _, v := range []string{"soon", "-1s"} {
		cfg, _ := env(t, "broker:\n  log_sync_interval: \""+v+"\"\n")
		if _, err := Parse([]string{"--config", cfg}, io.Discard); err == nil {
			t.Fatalf("%q accepted", v)
		}
	}
}
