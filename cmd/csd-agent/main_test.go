package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestParseSize(t *testing.T) {
	ok := map[string]int{"1MiB": 1 << 20, "512KiB": 512 << 10, "4096": 4096, "2M": 2 << 20, "1 GiB": 1 << 30, "64KB": 64 << 10, "10B": 10}
	for in, want := range ok {
		if got, err := parseSize(in); err != nil || got != want {
			t.Errorf("%q: %d %v", in, got, err)
		}
	}
	for _, in := range []string{"", "x", "-1MiB", "0", "3GiB", "1.5MiB"} {
		if _, err := parseSize(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestIsLoopbackAndSplit(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:7443": true, "[::1]:7443": true, "localhost:1": true,
		"192.0.2.10:7443": false, ":7443": false, "0.0.0.0:7443": false, "garbage": false} {
		if isLoopback(addr) != want {
			t.Errorf("%s", addr)
		}
	}
	if got := splitList(" a, ,b,"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatal(got)
	}
	if splitList("") != nil {
		t.Fatal("empty")
	}
}

func TestParseFlagsAndLogger(t *testing.T) {
	var out bytes.Buffer
	f, err := parseFlags([]string{"--listen", "127.0.0.1:0", "--ring-size", "2MiB"}, &out)
	if err != nil || f.listen != "127.0.0.1:0" || f.ringSize != "2MiB" || f.shellUser != "csd-shell" {
		t.Fatalf("%+v %v", f, err)
	}
	if _, err := parseFlags([]string{"--nope"}, &out); err == nil {
		t.Fatal("unknown flag")
	}
	if _, err := parseFlags([]string{"extra"}, &out); err == nil {
		t.Fatal("extra arg")
	}
	if _, err := newLogger("loud", &out); err == nil {
		t.Fatal("bad level")
	}
	t.Setenv("CSD_TEST_ENVOR", "x")
	if envOr("CSD_TEST_ENVOR", "d") != "x" || envOr("CSD_TEST_UNSET_ENVOR", "d") != "d" {
		t.Fatal("envOr")
	}
}

func writePEM(t *testing.T, dir string) (cert, key, ca string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "agent"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	kb, _ := x509.MarshalECPrivateKey(k)
	cert, key, ca = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), filepath.Join(dir, "ca.pem")
	os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	return
}

func TestBuildTLS(t *testing.T) {
	d := t.TempDir()
	cert, key, ca := writePEM(t, d)
	cfg, err := buildTLS(cert, key, ca)
	if err != nil || cfg.ClientCAs == nil || cfg.MinVersion == 0 {
		t.Fatal(err)
	}
	if _, err := buildTLS("", key, ca); err == nil {
		t.Fatal("missing cert accepted")
	}
	if _, err := buildTLS(filepath.Join(d, "nope"), key, ca); err == nil {
		t.Fatal("bad cert path")
	}
	if _, err := buildTLS(cert, key, filepath.Join(d, "nope")); err == nil {
		t.Fatal("bad ca path")
	}
	empty := filepath.Join(d, "empty.pem")
	os.WriteFile(empty, []byte("nothing"), 0o600)
	if _, err := buildTLS(cert, key, empty); err == nil {
		t.Fatal("empty ca")
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestRunErrors(t *testing.T) {
	ctx := context.Background()
	cases := [][]string{
		{"--insecure-dev", "--listen", "192.0.2.10:7443"},
		{"--ring-size", "huge"},
		{"--log-level", "x"},
		{"--listen", "127.0.0.1:0"}, // no TLS material
		{"--bogus"},
		{"--insecure-dev", "--listen", "127.0.0.1:99999"},
	}
	for _, args := range cases {
		if err := run(ctx, args, io.Discard, nil); err == nil {
			t.Errorf("%v: expected error", args)
		}
	}
}

func TestRunInsecureDev(t *testing.T) {
	sys := t.TempDir()
	os.MkdirAll(filepath.Join(sys, "class", "tty"), 0o755)
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	logs := &syncBuf{}
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{"--insecure-dev", "--listen", "127.0.0.1:0", "--sysfs-root", sys,
			"--proc-root", t.TempDir(), "--storage-paths", t.TempDir(), "--config", "/nonexistent.yaml"}, logs, ready)
	}()
	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("not ready")
	}
	resp, err := http.Get("http://" + addr + "/agent/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	var h contracts.Health
	json.NewDecoder(resp.Body).Decode(&h)
	resp.Body.Close()
	if h.Component != "agent" {
		t.Fatalf("%+v", h)
	}
	resp, err = http.Get("http://" + addr + "/agent/v1/usb/topology")
	if err != nil || resp.StatusCode != 200 {
		t.Fatal(err)
	}
	resp.Body.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown hung")
	}
	if !strings.Contains(logs.String(), "INSECURE DEV MODE") {
		t.Fatal("insecure mode not loudly logged")
	}
}

func TestRunTLS(t *testing.T) {
	d := t.TempDir()
	cert, key, ca := writePEM(t, d)
	os.MkdirAll(filepath.Join(d, "sys", "class", "tty"), 0o755)
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{"--listen", "127.0.0.1:0", "--tls-cert", cert, "--tls-key", key, "--client-ca", ca,
			"--sysfs-root", filepath.Join(d, "sys"), "--proc-root", d}, io.Discard, ready)
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
