package adminapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/perrosenlind/consoleserver/internal/app/secrets"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var bg = context.Background()

func put(t *testing.T, v *secrets.Vault, name string, kind secrets.Kind, val []byte) string {
	t.Helper()
	md, err := v.Put(bg, secrets.PutRequest{Name: name, Kind: kind, Value: val}, contracts.Principal{Source: contracts.SourceWeb})
	if err != nil {
		t.Fatal(err)
	}
	return md.ID
}

func consumer(t *testing.T, v *secrets.Vault) *secrets.Consumer {
	t.Helper()
	c, err := secrets.NewConsumer(v, "test")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func sshKey(t *testing.T) []byte {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(blk)
}

func TestWorkflowAndNotifySecrets(t *testing.T) {
	v := openVault(t)
	id := put(t, v, "admin", secrets.KindPassword, []byte("S3cr3t-Pa55"))
	c := consumer(t, v)
	wf := NewWorkflowSecrets(c, v)
	nt := NewNotifySecrets(c, v)
	for _, ref := range []string{"vault:admin", "secret:admin", "admin", "name:admin", id, "vault:" + id} {
		if got, err := wf.ResolveSecret(bg, ref); err != nil || got != "S3cr3t-Pa55" {
			t.Fatalf("wf %s: %q %v", ref, got, err)
		}
		if got, err := nt.ResolveSecret(bg, ref); err != nil || got != "S3cr3t-Pa55" {
			t.Fatalf("notify %s: %q %v", ref, got, err)
		}
	}
	for _, ref := range []string{"vault:nope", "", "vault:"} {
		if _, err := wf.ResolveSecret(bg, ref); !secrets.IsCode(err, contracts.ErrNotFound) {
			t.Fatalf("%q: %v", ref, err)
		}
	}
	// ids only without a Manager
	idOnly := NewWorkflowSecrets(c, (*secrets.Vault)(nil))
	if got, err := idOnly.ResolveSecret(bg, id); err != nil || got != "S3cr3t-Pa55" {
		t.Fatal(err)
	}
	for _, ref := range []string{"admin", "name:" + id} {
		if _, err := idOnly.ResolveSecret(bg, ref); !secrets.IsCode(err, contracts.ErrNotFound) {
			t.Fatalf("%s: %v", ref, err)
		}
	}
	if _, err := idOnly.ResolveSecret(bg, "sec_"+strings.Repeat("0", 32)); !secrets.IsCode(err, contracts.ErrNotFound) {
		t.Fatal(err)
	}
	// nil consumer
	if _, err := NewWorkflowSecrets(nil, v).ResolveSecret(bg, id); !secrets.IsCode(err, contracts.ErrUnavailable) {
		t.Fatal(err)
	}
	var nilRes *Resolver
	if _, err := nilRes.Bytes(bg, id); err == nil {
		t.Fatal("want error")
	}
	// cancelled context passes through
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if _, err := wf.ResolveSecret(ctx, id); err == nil {
		t.Fatal("want ctx error")
	}
	// closed vault → generic unavailable, no vault text
	_ = v.Close()
	_, err := wf.ResolveSecret(bg, "admin")
	if !secrets.IsCode(err, contracts.ErrUnavailable) {
		t.Fatal(err)
	}
	if _, err := idOnly.ResolveSecret(bg, id); !secrets.IsCode(err, contracts.ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestPluginSecrets(t *testing.T) {
	v := openVault(t)
	put(t, v, "api-token", secrets.KindToken, []byte("tok-123"))
	ps := NewPluginSecrets(consumer(t, v), v)
	b, err := ps.Resolve(bg, "api-token")
	if err != nil || string(b) != "tok-123" {
		t.Fatalf("%q %v", b, err)
	}
	// the returned slice is a copy: resolving again still works after zeroing ours
	clear(b)
	if b2, _ := ps.Resolve(bg, "api-token"); string(b2) != "tok-123" {
		t.Fatal("copy semantics broken")
	}
	if _, err := ps.Resolve(bg, "missing"); !secrets.IsCode(err, contracts.ErrNotFound) {
		t.Fatal(err)
	}
}

func TestTransferCredentials(t *testing.T) {
	v := openVault(t)
	pw := put(t, v, "ftp", secrets.KindPassword, []byte("ftp-pass"))
	key := sshKey(t)
	k := put(t, v, "sftp-key", secrets.KindSSHPrivateKey, key)
	psk := put(t, v, "wifi", secrets.KindWiFiPSK, []byte("wifi-passphrase"))
	tc := NewTransferCredentials(consumer(t, v), v)
	c, err := tc.Credential(bg, pw)
	if err != nil || c.Password != "ftp-pass" || c.PrivateKey != nil {
		t.Fatalf("%v", err)
	}
	c, err = tc.Credential(bg, k)
	if err != nil || string(c.PrivateKey) != string(key) || c.Password != "" {
		t.Fatalf("%v", err)
	}
	if _, err := tc.Credential(bg, psk); !secrets.IsCode(err, contracts.ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := tc.Credential(bg, "nope"); !secrets.IsCode(err, contracts.ErrNotFound) {
		t.Fatal(err)
	}
}
