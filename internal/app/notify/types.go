// Package notify delivers events to webhook and ntfy targets (§42, §76)
// with retries/backoff, a bounded queue, per-target rate limits, delivery
// status events, and event→target routing (e.g. health → ntfy).
package notify

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Limits.
const (
	MaxTargets     = 64
	MaxRoutes      = 64
	MaxHeaders     = 32
	MaxTemplateLen = 16 << 10
	MaxRetries     = 10
	maxRespRead    = 4 << 10
)

// TargetType is webhook or ntfy.
type TargetType string

const (
	TypeWebhook TargetType = "webhook"
	TypeNtfy    TargetType = "ntfy"
)

// Webhook is a generic HTTP webhook.
type Webhook struct {
	Method  string            `json:"method,omitempty"` // default POST
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	// Template is a JSON body template with ${event.*} placeholders whose
	// values are inserted JSON-escaped (without quotes). Empty = event JSON.
	Template string `json:"template,omitempty"`
	// TokenRef is a secret reference sent as "Authorization: Bearer <token>".
	TokenRef string `json:"token_ref,omitempty"`
	// HMACSecretRef enables "<HMACHeader>: sha256=<hex hmac(body)>".
	HMACSecretRef string `json:"hmac_secret_ref,omitempty"`
	HMACHeader    string `json:"hmac_header,omitempty"` // default X-CSD-Signature
}

// Ntfy is an ntfy.sh-compatible target.
type Ntfy struct {
	Server   string   `json:"server"` // e.g. https://ntfy.example.org
	Topic    string   `json:"topic"`
	Priority int      `json:"priority,omitempty"` // 1..5; 0 = derived from severity
	Tags     []string `json:"tags,omitempty"`
	TokenRef string   `json:"token_ref,omitempty"`
	Title    string   `json:"title,omitempty"`   // template; default "${event.type}"
	Message  string   `json:"message,omitempty"` // template; default "${event.message}"
}

// Target is a notification destination.
type Target struct {
	ID         string             `json:"id"`
	Name       string             `json:"name"`
	Type       TargetType         `json:"type"`
	Enabled    bool               `json:"enabled"`
	Webhook    *Webhook           `json:"webhook,omitempty"`
	Ntfy       *Ntfy              `json:"ntfy,omitempty"`
	RateMax    int                `json:"rate_max,omitempty"` // deliveries per RatePer (default 30/min)
	RatePer    contracts.Duration `json:"rate_per,omitempty"`
	MaxRetries *int               `json:"max_retries,omitempty"` // default 3
	Timeout    contracts.Duration `json:"timeout,omitempty"`     // per attempt, default 10s
	CreatedAt  time.Time          `json:"created_at"`
	UpdatedAt  time.Time          `json:"updated_at"`
}

// Route forwards events matching Filter to Targets.
type Route struct {
	ID      string        `json:"id"`
	Name    string        `json:"name"`
	Enabled bool          `json:"enabled"`
	Filter  events.Filter `json:"filter"`
	Targets []string      `json:"targets"`
}

// DeliveryState is the outcome of a delivery.
type DeliveryState string

const (
	StateQueued      DeliveryState = "queued"
	StateRetrying    DeliveryState = "retrying"
	StateDelivered   DeliveryState = "delivered"
	StateFailed      DeliveryState = "failed"
	StateDropped     DeliveryState = "dropped"      // queue full
	StateRateLimited DeliveryState = "rate_limited" // per-target rate limit
)

// Delivery records one notification attempt series.
type Delivery struct {
	ID         string        `json:"id"`
	TargetID   string        `json:"target_id"`
	EventID    string        `json:"event_id,omitempty"`
	EventType  string        `json:"event_type,omitempty"`
	State      DeliveryState `json:"state"`
	Attempts   int           `json:"attempts"`
	StatusCode int           `json:"status_code,omitempty"`
	Error      string        `json:"error,omitempty"`
	TS         time.Time     `json:"ts"`
}

// SecretResolver resolves secret references (vault, §71).
type SecretResolver interface {
	ResolveSecret(ctx context.Context, ref string) (string, error)
}

// Persister stores targets and routes durably (optional).
type Persister interface {
	Load(ctx context.Context) ([]Target, []Route, error)
	SaveTarget(ctx context.Context, t Target) error
	DeleteTarget(ctx context.Context, id string) error
	SaveRoute(ctx context.Context, r Route) error
	DeleteRoute(ctx context.Context, id string) error
}

func (t *Target) retries() int {
	if t.MaxRetries == nil {
		return 3
	}
	return *t.MaxRetries
}

func (t *Target) timeout() time.Duration {
	if t.Timeout <= 0 {
		return 10 * time.Second
	}
	return time.Duration(t.Timeout)
}

func validHTTPURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("url must be an absolute http(s) URL")
	}
	return nil
}

// Validate normalises and checks a target.
func (t *Target) Validate() error {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" {
		return fmt.Errorf("name required")
	}
	if t.RateMax < 0 || t.RatePer < 0 {
		return fmt.Errorf("rate limits must not be negative")
	}
	if t.RateMax == 0 {
		t.RateMax, t.RatePer = 30, contracts.Duration(time.Minute)
	}
	if t.RatePer == 0 {
		t.RatePer = contracts.Duration(time.Minute)
	}
	if r := t.retries(); r < 0 || r > MaxRetries {
		return fmt.Errorf("max_retries must be 0..%d", MaxRetries)
	}
	if t.Timeout < 0 || time.Duration(t.Timeout) > 2*time.Minute {
		return fmt.Errorf("timeout must be <= 2m")
	}
	switch t.Type {
	case TypeWebhook:
		w := t.Webhook
		if w == nil || t.Ntfy != nil {
			return fmt.Errorf("webhook target requires webhook config only")
		}
		if w.Method == "" {
			w.Method = "POST"
		}
		w.Method = strings.ToUpper(w.Method)
		switch w.Method {
		case "POST", "PUT", "PATCH", "GET":
		default:
			return fmt.Errorf("method must be POST, PUT, PATCH or GET")
		}
		if err := validHTTPURL(w.URL); err != nil {
			return err
		}
		if len(w.Headers) > MaxHeaders {
			return fmt.Errorf("at most %d headers", MaxHeaders)
		}
		for k, v := range w.Headers {
			if k == "" || strings.ContainsAny(k, "\r\n: ") || strings.ContainsAny(v, "\r\n") {
				return fmt.Errorf("invalid header %q", k)
			}
		}
		if len(w.Template) > MaxTemplateLen {
			return fmt.Errorf("template too long")
		}
		if w.Template != "" {
			if _, err := RenderJSON(w.Template, sampleEvent()); err != nil {
				return err
			}
		}
		if w.HMACHeader == "" {
			w.HMACHeader = "X-CSD-Signature"
		}
	case TypeNtfy:
		n := t.Ntfy
		if n == nil || t.Webhook != nil {
			return fmt.Errorf("ntfy target requires ntfy config only")
		}
		n.Server = strings.TrimRight(n.Server, "/")
		if err := validHTTPURL(n.Server); err != nil {
			return fmt.Errorf("server: %v", err)
		}
		if n.Topic == "" || strings.ContainsAny(n.Topic, "/?#& ") || len(n.Topic) > 64 {
			return fmt.Errorf("topic required (no /?#& or spaces, max 64)")
		}
		if n.Priority < 0 || n.Priority > 5 {
			return fmt.Errorf("priority must be 1..5 (0 = by severity)")
		}
		if len(n.Tags) > 16 {
			return fmt.Errorf("at most 16 tags")
		}
		for _, tg := range n.Tags {
			if strings.ContainsAny(tg, ",\r\n") {
				return fmt.Errorf("invalid tag %q", tg)
			}
		}
		if len(n.Title) > 1024 || len(n.Message) > MaxTemplateLen {
			return fmt.Errorf("title/message template too long")
		}
	default:
		return fmt.Errorf("type must be webhook or ntfy")
	}
	return nil
}

// Validate checks a route.
func (r *Route) Validate() error {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" {
		return fmt.Errorf("name required")
	}
	if len(r.Targets) == 0 || len(r.Targets) > MaxTargets {
		return fmt.Errorf("1..%d targets required", MaxTargets)
	}
	if r.Filter.MinSeverity != "" && !events.ValidSeverity(r.Filter.MinSeverity) {
		return fmt.Errorf("invalid filter.min_severity")
	}
	return nil
}

func sampleEvent() contracts.Event {
	return contracts.Event{ID: "ev_test", TS: time.Unix(0, 0).UTC(), Severity: "info", Category: "notify",
		Type: "notify.test", Message: "test notification", Source: contracts.SourceSystem,
		Data: map[string]any{"example": "value"}}
}
