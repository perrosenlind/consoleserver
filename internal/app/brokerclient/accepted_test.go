package brokerclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Regression: the broker answers a risk-held line with 202 + an
// approval_required envelope. The client used to treat any 2xx as success, so
// the web terminal never received the refusal and showed no confirm prompt.
func TestAcceptedErrorEnvelope(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	c, err := New(srv.URL, nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	body = `{"error":{"code":"approval_required","message":"risk rule Factory reset requires confirmation","details":{"approval_id":"apr-1","mode":"confirm","line_erase":"del","line_length":20}}}`
	err = c.Send(ctx, "s1", contracts.TXRequest{Data: []byte("\r")})
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrApprovalRequired || ce.Details["approval_id"] != "apr-1" || ce.Details["mode"] != "confirm" ||
		ce.Details["line_erase"] != "del" || ce.Details["line_length"] != float64(20) {
		t.Fatalf("want approval_required with details, got %v", err)
	}

	// A 202 with a normal body (or none) is still success.
	body = `{"id":"job-1","state":"running"}`
	var out map[string]any
	if err := c.do(ctx, http.MethodPost, "/broker/v1/x", nil, &out); err != nil || out["id"] != "job-1" {
		t.Fatalf("202 success body: err=%v out=%v", err, out)
	}
	body = ``
	if err := c.Send(ctx, "s1", contracts.TXRequest{Data: []byte("a")}); err != nil {
		t.Fatalf("empty 202: %v", err)
	}
	// An object that merely contains an "error" key next to other data is not an envelope.
	body = `{"error":{"code":"x"},"state":"failed"}`
	if err := c.do(ctx, http.MethodPost, "/broker/v1/x", nil, &out); err != nil {
		t.Fatalf("non-envelope 202 must decode, got %v", err)
	}
}

func TestAcceptedErrorHelper(t *testing.T) {
	for in, want := range map[string]bool{
		`{"error":{"code":"approval_required"}}`: true,
		`{"error":{"message":"no code"}}`:        false,
		`{"error":{"code":"x"},"id":"1"}`:        false,
		`[]`:                                     false,
		`not json`:                               false,
		``:                                       false,
	} {
		if got := acceptedError([]byte(in)) != nil; got != want {
			t.Errorf("%q: got %v want %v", in, got, want)
		}
	}
}
