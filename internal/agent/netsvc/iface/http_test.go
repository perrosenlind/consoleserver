package iface

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func serve(t *testing.T, e *env, az httpx.Authorizer) *http.ServeMux {
	t.Helper()
	mux := http.NewServeMux()
	e.m.Register(mux, az)
	return mux
}

func do(mux *http.ServeMux, method, path, body string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	return w
}

func TestHTTPEndpoints(t *testing.T) {
	e := newEnv(t)
	mux := serve(t, e, httpx.AllowAll)
	cases := []struct {
		method, path, body string
		status             int
		contains           string
	}{
		{"GET", "/agent/v1/network/interfaces", "", 200, `"name":"eth0"`},
		{"GET", "/agent/v1/network/interfaces/eth1", "", 200, `"kind":"usb-ethernet"`},
		{"GET", "/agent/v1/network/interfaces/nope0", "", 404, `"not_found"`},
		{"PUT", "/agent/v1/network/interfaces/eth1/static", `{"addrs":["198.51.100.5/24"],"gateway":"198.51.100.1"}`, 200, `"applied":true`},
		{"PUT", "/agent/v1/network/interfaces/eth1/static", `{"addrs":["nope"]}`, 400, `invalid_argument`},
		{"PUT", "/agent/v1/network/interfaces/eth1/static", `{"unknown":1}`, 400, `invalid_argument`},
		{"PUT", "/agent/v1/network/interfaces/eth1/link", `{"up":false}`, 200, `"admin_up":false`},
		{"PUT", "/agent/v1/network/interfaces/eth1/link", `{"up":`, 400, `invalid_argument`},
		{"POST", "/agent/v1/network/interfaces/lo/dhcp", `{}`, 400, `loopback`},
		{"POST", "/agent/v1/network/interfaces/eth1/dhcp", `{bad`, 400, `invalid_argument`},
		{"DELETE", "/agent/v1/network/interfaces/eth1/dhcp", "", 409, `not running`},
		{"DELETE", "/agent/v1/network/interfaces/eth1/dhcp?revert_after=xx", "", 400, `revert_after`},
		{"POST", "/agent/v1/network/vlans", `{"parent":"eth1","id":30}`, 201, `"name":"eth1.30"`},
		{"POST", "/agent/v1/network/vlans", `{"parent":"eth1","id":0}`, 400, `VLAN id`},
		{"POST", "/agent/v1/network/vlans", `[`, 400, `invalid_argument`},
		{"DELETE", "/agent/v1/network/vlans/eth1.30?revert_after=30s", "", 200, `"applied":true`},
		{"DELETE", "/agent/v1/network/vlans/eth1.30?revert_after=x", "", 400, `revert_after`},
		{"GET", "/agent/v1/network/transactions", "", 200, `"items":[]`},
		{"GET", "/agent/v1/network/transactions/tx-x", "", 404, `not_found`},
		{"POST", "/agent/v1/network/transactions/tx-x/confirm", "", 404, `not_found`},
		{"POST", "/agent/v1/network/transactions/tx-x/revert", "", 404, `not_found`},
	}
	for _, c := range cases {
		w := do(mux, c.method, c.path, c.body)
		if w.Code != c.status || !strings.Contains(w.Body.String(), c.contains) {
			t.Errorf("%s %s: %d %s (want %d containing %q)", c.method, c.path, w.Code, w.Body.String(), c.status, c.contains)
		}
	}
}

func TestHTTPTransactionFlow(t *testing.T) {
	e := newEnv(t)
	mux := serve(t, e, httpx.AllowAll)
	w := do(mux, "PUT", "/agent/v1/network/interfaces/eth0/static", `{"addrs":["192.0.2.20/24"],"revert_after":"30s"}`)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var res ChangeResult
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || !res.Pending || res.Transaction == nil {
		t.Fatalf("%+v %v", res, err)
	}
	id := res.Transaction.ID
	if w := do(mux, "GET", "/agent/v1/network/transactions", ""); !strings.Contains(w.Body.String(), id) {
		t.Fatalf("list: %s", w.Body)
	}
	if w := do(mux, "GET", "/agent/v1/network/transactions/"+id, ""); w.Code != 200 {
		t.Fatalf("get: %d", w.Code)
	}
	if w := do(mux, "POST", "/agent/v1/network/transactions/"+id+"/confirm", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"confirmed"`) {
		t.Fatalf("confirm: %d %s", w.Code, w.Body)
	}
	w = do(mux, "PUT", "/agent/v1/network/interfaces/eth0/link", `{"up":false}`)
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if w := do(mux, "POST", "/agent/v1/network/transactions/"+res.Transaction.ID+"/revert", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"reverted"`) {
		t.Fatalf("revert: %d %s", w.Code, w.Body)
	}
}

func TestHTTPAuthz(t *testing.T) {
	e := newEnv(t)
	var actions []string
	az := httpx.AuthorizerFunc(func(r *http.Request, action string) error {
		actions = append(actions, action)
		if action == ActionWrite {
			return errors.New("identity broker not allowed")
		}
		return nil
	})
	mux := serve(t, e, az)
	if w := do(mux, "GET", "/agent/v1/network/interfaces", ""); w.Code != 200 {
		t.Fatalf("read denied: %d", w.Code)
	}
	w := do(mux, "PUT", "/agent/v1/network/interfaces/eth1/link", `{"up":true}`)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), string(contracts.ErrForbidden)) {
		t.Fatalf("write allowed: %d %s", w.Code, w.Body)
	}
	if strings.Join(actions, ",") != "network.read,network.write" {
		t.Fatalf("actions %v", actions)
	}
	e.nl.Fail["links"] = errors.New("down")
	if w := do(mux, "GET", "/agent/v1/network/interfaces", ""); w.Code != 503 {
		t.Fatalf("list error: %d", w.Code)
	}
}
