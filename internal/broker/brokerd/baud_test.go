package brokerd

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/brokerclient"
	"github.com/perrosenlind/consoleserver/internal/broker/adapters"
	"github.com/perrosenlind/consoleserver/internal/broker/backend/fake"
	"github.com/perrosenlind/consoleserver/internal/broker/session"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestBaudDetectEndpoint(t *testing.T) {
	_, s, state := devBroker(t, "")
	r := start(t, s, Hooks{})
	d := openDB(t, state)
	bc, _ := brokerclient.New("http://"+r.addr, nil, brokerclient.Options{})
	ctx := context.Background()
	var sess contracts.Session
	eventually(t, "adapter", func() bool {
		var err error
		sess, err = bc.OpenSession(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: key,
			Principal: contracts.Principal{Name: "t", Source: contracts.SourceREST}})
		return err == nil
	})
	post := func(body string, client string) (int, string) {
		req, _ := http.NewRequest("POST", "http://"+r.addr+"/broker/v1/sessions/"+sess.ID+"/baud-detect", strings.NewReader(body))
		req.Header.Set("X-CSD-Client-Id", client)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, b := post(`{"candidates":[9600,115200],"dwell":"100ms"}`, "c1"); code != 200 || !strings.Contains(b, `"restored":true`) {
		t.Fatal(code, b)
	}
	// Another holder has the lock: 409.
	if _, err := bc.AcquireConfigLock(ctx, sess.ID, contracts.Principal{Name: "x", Source: contracts.SourceWeb, ClientID: "other"}, 0); err != nil {
		t.Fatal(err)
	}
	if code, b := post(`{"candidates":[9600],"dwell":"100ms"}`, "c1"); code != 409 {
		t.Fatal(code, b)
	}
	// Accepted settings are stored on the adapter.
	fb := fake.New()
	fb.AddPort(key)
	mgr := session.New(session.Config{Backend: fb, Adapters: adapters.Resolver{DB: d}})
	defer mgr.Shutdown(ctx)
	ms, err := mgr.OpenSession(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: key})
	if err != nil {
		t.Fatal(err)
	}
	st := contracts.DefaultSerialSettings()
	st.Baud = 57600
	if err := (adapterAccepter{mgr: mgr, db: d}).Accept(ctx, ms.ID, st, contracts.Principal{}); err != nil {
		t.Fatal(err)
	}
	if ad, _ := d.Adapters().GetByKey(ctx, key); ad.Settings.Baud != 57600 {
		t.Fatal(ad.Settings)
	}
	if err := (adapterAccepter{mgr: mgr, db: d}).Accept(ctx, "nope", st, contracts.Principal{}); err == nil {
		t.Fatal("unknown session")
	}
}
