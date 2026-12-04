package config

import (
	"strings"
	"testing"
	"time"
)

func TestAuthConfig(t *testing.T) {
	// existing configs without app.auth keep the defaults and validate
	c, err := Parse([]byte("app:\n  listeners:\n    - { service: web, address: \"127.0.0.1:8443\", tls: self-signed }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.App.Auth.SessionIdleTimeout.D() != 8*time.Hour || c.App.Auth.SessionMaxLifetime.D() != 168*time.Hour || c.App.Auth.Disabled {
		t.Fatalf("%+v", c.App.Auth)
	}
	c, _ = Parse([]byte("app:\n  auth:\n    session_idle_timeout: 30m\n    session_max_lifetime: 24h\n    disabled: true\n"))
	if err := c.Validate(); err != nil || !c.App.Auth.Disabled || c.App.Auth.SessionIdleTimeout.D() != 30*time.Minute {
		t.Fatal(err, c.App.Auth)
	}
	for _, bad := range []string{
		"app:\n  auth:\n    session_idle_timeout: 10s\n",
		"app:\n  auth:\n    session_max_lifetime: 10000h\n",
		"app:\n  auth:\n    session_idle_timeout: 48h\n    session_max_lifetime: 24h\n",
	} {
		c, _ := Parse([]byte(bad))
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "app.auth") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
