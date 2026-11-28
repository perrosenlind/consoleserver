package agentd

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/pki"
)

// client returns an mTLS client for component (server identity "agent").
func client(t *testing.T, state, comp string) *http.Client {
	t.Helper()
	rot, err := pki.NewRotator(pki.RotatorOptions{StateDir: state, Component: comp})
	if err != nil {
		t.Fatal(err)
	}
	return rot.HTTPClient(pki.IdentityAgent)
}

func status(t *testing.T, c *http.Client, method, url, body string) int {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

func TestRunMTLS(t *testing.T) {
	cfg, state := env(t, "")
	initPKI(t, state, "agent", "broker", "app")
	s, err := Parse([]string{"--config", cfg, "--listen", "127.0.0.1:0", "--sysfs-root", t.TempDir(), "--proc-root", t.TempDir()}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	s.RunDir = t.TempDir()
	r := start(t, s, Hooks{NetDeps: fakeNet()})
	base := "https://" + r.addr
	broker, app := client(t, state, "broker"), client(t, state, "app")
	for _, c := range []struct {
		c            *http.Client
		method, path string
		want         int
	}{
		{broker, "GET", "/agent/v1/serial/ports", 200},
		{app, "GET", "/agent/v1/serial/ports", 403},
		{app, "GET", "/agent/v1/services", 200},
		{broker, "GET", "/agent/v1/services", 403},
		{app, "GET", "/agent/v1/network/transactions", 200},
		{broker, "GET", "/agent/v1/pki/crl", 200},
		{app, "GET", "/agent/v1/health", 200},
		{broker, "GET", "/agent/v1/pki/renew", 405},
	} {
		if got := status(t, c.c, c.method, base+c.path, ""); got != c.want {
			t.Errorf("%s %s: %d want %d", c.method, c.path, got, c.want)
		}
	}
	// The broker renews its own certificate through the agent.
	rot, err := pki.NewRotator(pki.RotatorOptions{StateDir: state, Component: "broker", AgentURL: base})
	if err != nil {
		t.Fatal(err)
	}
	old := rot.Leaf().SerialNumber
	if err := rot.Renew(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rot.Leaf().SerialNumber.Cmp(old) == 0 {
		t.Fatal("not renewed")
	}
	s.Listen = r.addr
	var out bytes.Buffer
	if code := Healthcheck(context.Background(), s, &out); code != 0 || !strings.Contains(out.String(), "agent") {
		t.Fatal(code, out.String())
	}
}

func TestRunManualTLS(t *testing.T) {
	cfg, state := env(t, "")
	initPKI(t, state, "agent", "broker")
	d := pki.ComponentDir(state, "agent")
	s, err := Parse([]string{"--config", cfg, "--listen", "127.0.0.1:0", "--no-network-services", "--sysfs-root", t.TempDir(),
		"--tls-cert", filepath.Join(d, "cert.pem"), "--tls-key", filepath.Join(d, "key.pem"), "--client-ca", filepath.Join(d, "ca.pem")}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	r := start(t, s, Hooks{})
	if got := status(t, client(t, state, "broker"), "GET", "https://"+r.addr+"/agent/v1/serial/ports", ""); got != 200 {
		t.Fatal(got)
	}
	s.Listen = r.addr
	if code := Healthcheck(context.Background(), s, io.Discard); code != 0 {
		t.Fatal(code)
	}
	// Broken manual material.
	s.TLSKey = filepath.Join(t.TempDir(), "missing.pem")
	if err := Run(context.Background(), s, io.Discard, Hooks{}); err == nil {
		t.Fatal("expected cert error")
	}
	if code := Healthcheck(context.Background(), s, io.Discard); code != 1 {
		t.Fatal(code)
	}
	if _, err := manualServerTLS(filepath.Join(d, "cert.pem"), filepath.Join(d, "key.pem"), filepath.Join(d, "nope")); err == nil {
		t.Fatal("ca")
	}
	empty := filepath.Join(t.TempDir(), "e.pem")
	_ = os.WriteFile(empty, []byte("x"), 0o600)
	if _, err := loadPool(empty); err == nil {
		t.Fatal("empty pool")
	}
}

func TestRunNoAgentCert(t *testing.T) {
	cfg, state := env(t, "")
	initPKI(t, state) // CA only
	s, err := Parse([]string{"--config", cfg, "--listen", "127.0.0.1:0", "--no-network-services"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), s, io.Discard, Hooks{}); err == nil || !strings.Contains(err.Error(), "pki issue agent") {
		t.Fatal(err)
	}
}
