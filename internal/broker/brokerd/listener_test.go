package brokerd

import (
	"context"
	"crypto/tls"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestListenerCheckTLSHandshake: the TLS probe completes a handshake, so the server logs no
// "TLS handshake error" (the former bare TCP probe did, every 15 s).
func TestListenerCheckTLSHandshake(t *testing.T) {
	var logs syncBuf
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config.ErrorLog = log.New(&logs, "", 0)
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	ctx := context.Background()
	check := listenerCheck(addr, func() *tls.Config { return &tls.Config{InsecureSkipVerify: true} }) //nolint:gosec // test server
	for range 3 {
		if err := check(ctx); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if strings.Contains(logs.String(), "handshake error") {
		t.Fatalf("TLS probe logged: %s", logs.String())
	}
	if err := listenerCheck(addr, nil)(ctx); err != nil {
		t.Fatal(err)
	}
	if err := listenerCheck("127.0.0.1:1", func() *tls.Config { return &tls.Config{} })(ctx); err == nil {
		t.Fatal("closed port")
	}
	if err := listenerCheck("127.0.0.1:1", nil)(ctx); err == nil {
		t.Fatal("closed port")
	}
}
