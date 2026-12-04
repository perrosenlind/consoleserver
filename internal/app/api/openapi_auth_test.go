package api

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func TestOpenAPIDocumentsAuth(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(OpenAPI(), &doc); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/auth/providers", "/auth/login", "/auth/login/passkey/begin", "/auth/login/passkey/finish", "/auth/logout",
		"/auth/me", "/auth/me/password", "/auth/me/reverify", "/auth/me/passkeys", "/auth/me/passkeys/begin", "/auth/me/passkeys/finish",
		"/auth/me/passkeys/{id}", "/auth/me/passkeys/reverify/begin", "/auth/me/passkeys/reverify/finish", "/auth/me/tokens",
		"/auth/me/tokens/{id}", "/auth/me/sessions", "/auth/me/sessions/{id}", "/auth/users", "/auth/users/{id}",
		"/auth/users/{id}/password", "/auth/users/{id}/passkeys", "/auth/users/{id}/passkeys/{pid}", "/auth/settings"} {
		if len(doc.Paths[p]) == 0 {
			t.Errorf("%s not documented", p)
		}
	}
}
