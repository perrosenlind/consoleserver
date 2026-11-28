package adminapi

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// TestNoPlaintextInAnyResponse drives every route (success and error
// paths) after storing distinctive values and asserts that neither the
// values nor their encodings appear in any response body, header or log.
// Not parallel: it swaps slog's default logger.
func TestNoPlaintextInAnyResponse(t *testing.T) {
	var defLog bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&defLog, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(prev)

	canaries := []string{"Canary-ZQX9-Value-7f3e", "Canary-B64-Variant-41aa", "Canary-Replaced-9c0d", "Canary-Rejected-55ee"}
	e := newEnv(t)
	id := e.createSecret("leak-a", canaries[0])
	m := e.expect(e.do("POST", "/api/v1/secrets", map[string]any{"name": "leak-b", "kind": "token",
		"value_b64": base64.StdEncoding.EncodeToString([]byte(canaries[1]))}), http.StatusCreated, "")
	id2 := m["id"].(string)
	e.expect(e.do("PUT", "/api/v1/secrets/"+id2, map[string]any{"value": canaries[2]}), 200, "")

	rej := canaries[3]
	// error paths that carry a value
	for _, body := range []any{
		`{"name":"x","value":"` + rej + `"`,                                              // malformed
		`{"name":"x","value":"` + rej + `","value_b64":"eA=="}`,                          // both
		`{"name":"x","value":"` + rej + `","nope":1}`,                                    // unknown field
		`{"name":"x","value":"` + rej + `","` + rej + `":1}`,                             // canary as key
		map[string]any{"name": "x", "kind": "wifi_psk", "value": rej + "\x01"},           // invalid psk
		map[string]any{"name": "x", "kind": "ssh_private_key", "value": rej},             // invalid key
		map[string]any{"name": "x", "kind": "tls_private_key", "value": rej},             // invalid tls key
		map[string]any{"name": "leak-a", "value": rej},                                   // duplicate name
		map[string]any{"name": "x", "kind": "password", "value": rej, "passphrase": rej}, // passphrase on password
		map[string]any{"name": "x", "kind": "bogus", "value": rej},                       // bad kind
		`{"name":"x","value":"` + rej + `\q"}`,                                           // bad escape
	} {
		w := e.do("POST", "/api/v1/secrets", body)
		if w.Code < 400 {
			t.Fatalf("expected error for %v: %d", body, w.Code)
		}
		e.do("PUT", "/api/v1/secrets/"+id, body)
	}

	// every read route
	e.expect(e.do("GET", "/api/v1/secrets", nil), 200, "")
	e.expect(e.do("GET", "/api/v1/secrets?limit=1", nil), 200, "")
	e.expect(e.do("GET", "/api/v1/secrets/"+id, nil), 200, "")
	e.expect(e.do("GET", "/api/v1/secrets/"+id2, nil), 200, "")
	e.expect(e.do("GET", "/api/v1/secrets/vault", nil), 200, "")
	e.do("POST", "/api/v1/secrets/vault/rotate", nil)
	e.do("POST", "/api/v1/secrets/vault/seal", nil)
	e.do("POST", "/api/v1/secrets/vault/unseal", `{"passphrase":"`+rej+`"}`)
	e.do("GET", "/api/v1/secrets/"+id, nil, asSource(contracts.SourceMCP))
	e.do("POST", "/api/v1/secrets", map[string]any{"name": "m", "value": rej}, asSource(contracts.SourceMCP))

	// backups and bundles
	bk := e.createBackup(nil)["id"].(string)
	e.do("GET", "/api/v1/backups", nil)
	e.do("GET", "/api/v1/backups/"+bk+"/download", nil)
	e.do("POST", "/api/v1/backups", map[string]any{"include_secrets": true, "passphrase": rej})
	e.do("POST", "/api/v1/backups/restore", map[string]any{"backup_id": bk, "dry_run": true})
	e.do("POST", "/api/v1/backups/restore", map[string]any{"backup_id": bk, "passphrase": rej})
	e.expect(e.do("POST", "/api/v1/backups/restore", map[string]any{"backup_id": bk}), 200, "")
	arch := e.do("GET", "/api/v1/backups/"+bk+"/download", nil).Body.Bytes()
	e.expect(e.upload(t, arch, map[string]string{"dry_run": "1"}), 200, "")
	e.expect(e.upload(t, arch, map[string]string{"mode": "merge"}), 200, "")
	e.upload(t, arch, map[string]string{"passphrase": rej})
	bn := e.expect(e.do("POST", "/api/v1/diagnostics-bundles", bundleBody()), http.StatusCreated, "")["name"].(string)
	e.do("GET", "/api/v1/diagnostics-bundles", nil)
	e.expect(e.do("GET", "/api/v1/diagnostics-bundles/"+bn+"/download", nil), 200, "")

	// deletes last
	e.refs[id] = []string{"connection_profile:p1"}
	e.do("DELETE", "/api/v1/secrets/"+id, nil)
	e.do("DELETE", "/api/v1/secrets/"+id+"?force=true", nil)
	e.do("DELETE", "/api/v1/secrets/"+id2, nil)
	e.do("DELETE", "/api/v1/backups/"+bk, nil)

	// nil-dep handlers too
	n := newEnv(t, func(d *Deps) { d.Secrets = nil; d.Backup = nil; d.Diag = nil })
	n.do("POST", "/api/v1/secrets", map[string]any{"name": "x", "value": rej})
	e.bodies.Write(n.bodies.Bytes())
	e.logs.Write(n.logs.Bytes())

	// positive control: the recorder sees metadata and downloads
	if !strings.Contains(e.bodies.String(), "leak-b") || !strings.Contains(e.bodies.String(), "manifest.json") {
		t.Fatal("response recorder did not capture bodies")
	}
	for _, c := range canaries {
		for _, enc := range []string{c,
			base64.StdEncoding.EncodeToString([]byte(c)),
			base64.URLEncoding.EncodeToString([]byte(c)),
			base64.RawStdEncoding.EncodeToString([]byte(c)),
			hex.EncodeToString([]byte(c)),
		} {
			for name, buf := range map[string]string{"responses": e.bodies.String(), "handler log": e.logs.String(), "default log": defLog.String()} {
				if strings.Contains(buf, enc) {
					t.Errorf("%s contains secret %q (encoding %q)", name, c, enc)
				}
			}
		}
	}
}
