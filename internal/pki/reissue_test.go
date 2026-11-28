package pki

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestReissueStale(t *testing.T) {
	ca, dir := newCA(t)
	now := time.Now()
	// fine
	if _, err := ca.IssueToDisk("agent", IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	// expired (issued 40 days ago with a 30-day lifetime)
	if _, err := ca.IssueToDisk("broker", IssueOptions{NotBefore: now.Add(-40 * 24 * time.Hour), Lifetime: DefaultCertLifetime, DNSNames: []string{"broker.invalid"}}); err != nil {
		t.Fatal(err)
	}
	// not yet valid (issued with a clock running ahead)
	if _, err := ca.IssueToDisk("app", IssueOptions{NotBefore: now.Add(72 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	// expiring within the window
	if _, err := ca.IssueToDisk("recovery", IssueOptions{NotBefore: now.Add(-25 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	// signed by another CA
	other, _ := newCA(t)
	foreign, _ := other.Issue("csdctl", IssueOptions{})
	if err := WriteComponent(dir, foreign); err != nil {
		t.Fatal(err)
	}
	// directory without certificate, unparsable, key missing; dirs that are skipped
	_ = os.MkdirAll(ComponentDir(dir, "empty"), 0o750)
	_ = os.MkdirAll(ComponentDir(dir, "junk"), 0o750)
	_ = os.WriteFile(filepath.Join(ComponentDir(dir, "junk"), CertFile), []byte("junk"), 0o644)
	nokey, _ := ca.Issue("nokey", IssueOptions{})
	nokey.KeyPEM = nil
	_ = WriteComponent(dir, nokey)
	_ = os.MkdirAll(filepath.Join(Dir(dir), "Not_A_Component"), 0o750)
	_ = os.WriteFile(filepath.Join(Dir(dir), "file"), nil, 0o644)

	got, err := ca.ReissueStale(DefaultReissueWithin)
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	var names []string
	for _, r := range got {
		reasons[r.Component] = r.Reason
		names = append(names, r.Component)
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "app,broker,csdctl,empty,junk,nokey,recovery" {
		t.Fatalf("%v", reasons)
	}
	for c, want := range map[string]string{"app": "not yet valid", "broker": "expired", "csdctl": "not signed", "empty": "missing",
		"junk": "unparsable", "nokey": "key missing", "recovery": "expires within"} {
		if !strings.HasPrefix(reasons[c], want) {
			t.Errorf("%s: %q", c, reasons[c])
		}
	}
	// The new certificates are valid now, keep SANs and verify against the CA.
	for _, c := range names {
		data, err := os.ReadFile(filepath.Join(ComponentDir(dir, c), CertFile))
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := ParseCertPEM(data)
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) || cert.CheckSignatureFrom(ca.Certificate()) != nil {
			t.Fatalf("%s: %v..%v", c, cert.NotBefore, cert.NotAfter)
		}
		if c == "broker" && (len(cert.DNSNames) != 1 || cert.DNSNames[0] != "broker.invalid") {
			t.Fatal("SANs lost")
		}
		if _, err := os.Stat(filepath.Join(ComponentDir(dir, c), KeyFile)); err != nil {
			t.Fatal(err)
		}
	}
	// Second run: nothing to do.
	if again, err := ca.ReissueStale(DefaultReissueWithin); err != nil || len(again) != 0 {
		t.Fatalf("%v %v", again, err)
	}
}

func TestReissueStaleErrors(t *testing.T) {
	ca, dir := newCA(t)
	_ = os.MkdirAll(ComponentDir(dir, "broker"), 0o750)
	// An unwritable component dir is reported; missing pki dir errors.
	_ = os.Chmod(ComponentDir(dir, "broker"), 0o500)
	defer os.Chmod(ComponentDir(dir, "broker"), 0o750)
	if _, err := ca.ReissueStale(time.Hour); err == nil || !strings.Contains(err.Error(), "broker") {
		t.Fatalf("want broker error, got %v", err)
	}
	ca2 := &CA{stateDir: filepath.Join(dir, "nowhere"), now: ca.now, cert: ca.cert, key: ca.key}
	if _, err := ca2.ReissueStale(time.Hour); err == nil {
		t.Fatal("want error")
	}
	if _, err := ca.IssueToDiskOwned("Bad", IssueOptions{}); err == nil {
		t.Fatal("want error")
	}
}

func TestChownLikeAsRoot(t *testing.T) {
	old := geteuid
	defer func() { geteuid = old }()
	geteuid = func() int { return 0 }
	dir := t.TempDir()
	f := filepath.Join(dir, "f")
	_ = os.WriteFile(f, nil, 0o600)
	// As a non-root user, chown to our own uid/gid succeeds; missing files are ignored.
	if err := chownLike(dir, f, filepath.Join(dir, "missing")); err != nil {
		t.Fatal(err)
	}
	if err := chownLike(filepath.Join(dir, "nodir"), f); err == nil {
		t.Fatal("want error")
	}
}
