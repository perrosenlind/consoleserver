package health

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func req(mux *http.ServeMux, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, r)
	return rec
}

func TestHTTP(t *testing.T) {
	h := newHarness(t, func(_ *Options, th *Thresholds) { th.Sustain = 1 })
	mux := http.NewServeMux()
	h.m.Register(mux)
	h.agent.set(func(s *AgentSnapshot) { s.Temps = []Temp{{Celsius: 75}} })
	h.poll(0)
	h.poll(time.Minute)

	rec := req(mux, "GET", "/api/v1/health/dashboard?window=30s", "")
	var d Dashboard
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &d) != nil || len(d.Conditions) != 1 || len(d.Series.Points) != 2 || d.Agent == nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := req(mux, "GET", "/api/v1/health/dashboard?window=x", ""); rec.Code != 400 {
		t.Fatal(rec.Code)
	}

	rec = req(mux, "GET", "/api/v1/health/conditions", "")
	var list struct{ Items []Condition }
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &list) != nil || len(list.Items) != 1 || list.Items[0].Name != CondTemperature {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	rec = req(mux, "GET", "/api/v1/health/conditions?all=1", "")
	if json.Unmarshal(rec.Body.Bytes(), &list) != nil || len(list.Items) < 3 {
		t.Fatalf("%s", rec.Body)
	}
	if rec := req(mux, "GET", "/api/v1/health/conditions?all=maybe", ""); rec.Code != 400 {
		t.Fatal(rec.Code)
	}

	rec = req(mux, "GET", "/api/v1/health/thresholds", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"temp_warn_c":70`) || !strings.Contains(rec.Body.String(), `"adapter_flap_window":"10m0s"`) {
		t.Fatalf("%s", rec.Body)
	}
	rec = req(mux, "PUT", "/api/v1/health/thresholds", `{"temp_warn_c":60,"notify_interval":"5m"}`)
	var th Thresholds
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &th) != nil || th.TempWarnC != 60 || th.NotifyInterval != contracts.Duration(5*time.Minute) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := req(mux, "PUT", "/api/v1/health/thresholds", `{"temp_warn_c":-1}`); rec.Code != 400 {
		t.Fatal(rec.Code)
	}
	if rec := req(mux, "PUT", "/api/v1/health/thresholds", strings.Repeat(" ", maxBody+1)); rec.Code != 400 {
		t.Fatal(rec.Code)
	}
}

func TestWriteErrorCodes(t *testing.T) {
	for err, want := range map[error]int{
		contracts.Errf(contracts.ErrNotFound, "x"):    404,
		contracts.Errf(contracts.ErrUnavailable, "x"): 503,
		contracts.Errf(contracts.ErrInternal, "x"):    500,
		errors.New("plain"):                           500,
	} {
		rec := httptest.NewRecorder()
		writeError(rec, err)
		if rec.Code != want {
			t.Errorf("%v: %d", err, rec.Code)
		}
	}
}
