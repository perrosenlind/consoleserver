package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/perrosenlind/consoleserver/internal/broker/api"
	"github.com/perrosenlind/consoleserver/internal/broker/wire"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestRegisterAndHealthHook(t *testing.T) {
	e := setup(t)
	s := api.New(e.m, api.Options{
		Register: func(mux *http.ServeMux) {
			mux.HandleFunc("POST /broker/v1/policy/reload", func(w http.ResponseWriter, _ *http.Request) {
				api.WriteJSON(w, 200, map[string]int{"version": 1})
			})
		},
		Health: func(context.Context) contracts.Health {
			return contracts.Health{Component: "broker", Status: "failing"}
		},
	})
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	defer s.Close()
	resp, err := http.Post(srv.URL+"/broker/v1/policy/reload", "application/json", nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatal(err, resp)
	}
	resp.Body.Close()
	resp, err = http.Get(srv.URL + "/broker/v1/health")
	if err != nil || resp.StatusCode != 503 {
		t.Fatal(err, resp)
	}
	resp.Body.Close()
}

func TestStreamTailReplay(t *testing.T) {
	e := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, _ := e.m.OpenSession(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter})
	_ = e.fb.InjectRX(adapter, []byte("history"))
	sess, _ := e.m.Session(s.ID)
	for sess.Ring().HeadSeq() == 0 {
		time.Sleep(time.Millisecond)
	}
	url := strings.Replace(e.srv.URL, "http", "ws", 1) + "/broker/v1/sessions/" + s.ID + "/stream?tail=1&source=MCP"
	c, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	for {
		_, data, err := c.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		f, err := wire.DecodeFrame(data)
		if err != nil {
			t.Fatal(err)
		}
		if f.Dir == contracts.DirRX && string(f.Data) == "history" {
			return
		}
	}
}
