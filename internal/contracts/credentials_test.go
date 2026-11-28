package contracts

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestCredentialsNeverLogged(t *testing.T) {
	req := OpenSessionRequest{Kind: KindSSH, Target: "p1", Principal: Principal{Name: "anonymous", Source: SourceREST},
		Connection:  &ConnectionTarget{Host: "192.0.2.5", Port: 22},
		Credentials: &SessionCredentials{Username: "admin", Password: []byte("hunter2"), Passphrase: []byte("pp")}}
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	log.Info("open", "req", req, "creds", req.Credentials)
	if strings.Contains(buf.String(), "hunter2") || strings.Contains(buf.String(), "aHVudGVyMg") || !strings.Contains(buf.String(), "REDACTED") {
		t.Fatalf("leaked: %s", buf.String())
	}
	// The wire format still carries them (app -> broker over mTLS).
	b, _ := json.Marshal(req)
	var back OpenSessionRequest
	if err := json.Unmarshal(b, &back); err != nil || string(back.Credentials.Password) != "hunter2" || back.Connection.Host != "192.0.2.5" {
		t.Fatal(err, string(b))
	}
	req.Credentials.Zero()
	if string(req.Credentials.Password) != "\x00\x00\x00\x00\x00\x00\x00" {
		t.Fatal("not zeroed")
	}
	var nilc *SessionCredentials
	nilc.Zero()
	if nilc.LogValue().String() != "<none>" {
		t.Fatal("nil")
	}
	if v := (OpenSessionRequest{Kind: KindSerial}).LogValue(); strings.Contains(v.String(), "credentials") {
		t.Fatal(v)
	}
	if SeqFromTail != ^uint64(0) {
		t.Fatal("sentinel")
	}
}

func TestErrorAndDuration(t *testing.T) {
	e := Errf(ErrNotFound, "x")
	if e.Error() != "not_found: x" {
		t.Fatal(e.Error())
	}
	var d Duration
	if err := d.UnmarshalText([]byte("1s")); err != nil {
		t.Fatal(err)
	}
	if b, _ := d.MarshalText(); string(b) != "1s" {
		t.Fatal(string(b))
	}
	if err := d.UnmarshalText([]byte("x")); err == nil {
		t.Fatal("bad")
	}
	if Now().Location().String() != "UTC" {
		t.Fatal("utc")
	}
}
