package logwriter

import (
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/redact"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// The production redactor buffers interactive keystrokes into lines, arms
// on password prompts seen in RX and flushes its pending line on close.
func TestLineRedactorIntegration(t *testing.T) {
	dir := t.TempDir()
	r := redact.NewRedactor(redact.Config{})
	w := newW(t, dir, func(o *Options) { o.Redactor = r })
	w.Offer(rxf(0, "Password: "))
	for i, c := range "hunter2\r" {
		w.Offer(contracts.Frame{TS: ts(time.Duration(i+1) * time.Millisecond), Dir: contracts.DirTX, Source: contracts.SourceWeb, Data: []byte(string(c))})
	}
	w.Offer(contracts.Frame{TS: ts(time.Second), Dir: contracts.DirTX, Source: contracts.SourceWeb, Data: []byte("show ru")})
	w.Close()
	recs := readAll(t, dir, "adp1", "s1", time.Time{}, time.Time{})
	var tx []string
	for _, rec := range recs {
		if rec.Dir == contracts.DirTX {
			tx = append(tx, string(rec.Data))
		}
	}
	if len(tx) != 2 || strings.Contains(tx[0], "hunter2") || tx[1] != "show ru" {
		t.Fatalf("tx records %q", tx)
	}
}
