package inventory

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func do(t *testing.T, mux *http.ServeMux, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, r)
	return rec
}

func TestHTTP(t *testing.T) {
	h := newHarness(t, nil)
	h.dev.setInv("dev1", fortiInv())
	mux := http.NewServeMux()
	h.svc.Register(mux)
	h.watch(t, "s1")

	rec := do(t, mux, "GET", "/api/v1/devices/dev1/inventory", "")
	var v InventoryView
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &v) != nil || v.Inventory.Vendor.Value != "fortinet" || len(v.Sessions) != 1 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := do(t, mux, "GET", "/api/v1/devices/nope/inventory", ""); rec.Code != 404 {
		t.Fatalf("%d", rec.Code)
	}

	rec = do(t, mux, "PUT", "/api/v1/devices/dev1/inventory/settings", `{"allow_active_probe":true}`)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	rec = do(t, mux, "GET", "/api/v1/devices/dev1/inventory/settings", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"allow_active_probe":true`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := do(t, mux, "GET", "/api/v1/devices/nope/inventory/settings", ""); rec.Code != 404 {
		t.Fatalf("%d", rec.Code)
	}
	if rec := do(t, mux, "PUT", "/api/v1/devices/nope/inventory/settings", `{}`); rec.Code != 404 {
		t.Fatalf("%d", rec.Code)
	}
	if rec := do(t, mux, "PUT", "/api/v1/devices/dev1/inventory/settings", `{`); rec.Code != 400 {
		t.Fatalf("%d", rec.Code)
	}

	rec = do(t, mux, "POST", "/api/v1/devices/dev1/inventory/identify", "")
	var ir IdentifyResult
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &ir) != nil || !ir.ActiveAllowed || len(ir.Probes) != 3 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := do(t, mux, "POST", "/api/v1/devices/dev1/inventory/identify", `{"session_id":"zz"}`); rec.Code != 404 {
		t.Fatalf("%d", rec.Code)
	}
	if rec := do(t, mux, "POST", "/api/v1/devices/dev1/inventory/identify", `[`); rec.Code != 400 {
		t.Fatalf("%d", rec.Code)
	}
	if rec := do(t, mux, "POST", "/api/v1/devices/dev1/inventory/identify", `{"x":"`+strings.Repeat("a", maxBody)+`"}`); rec.Code != 400 {
		t.Fatalf("too large: %d", rec.Code)
	}

	rec = do(t, mux, "PUT", "/api/v1/devices/dev1/inventory/hostname", `{"value":"FGT-LAB-Z","locked":true}`)
	var dev contracts.Device
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &dev) != nil || dev.Inventory.Hostname.Value != "FGT-LAB-Z" || !dev.Inventory.Hostname.Locked {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := do(t, mux, "PUT", "/api/v1/devices/dev1/inventory/color", `{"value":"x"}`); rec.Code != 400 {
		t.Fatalf("%d", rec.Code)
	}
	if rec := do(t, mux, "PUT", "/api/v1/devices/dev1/inventory/model", ``); rec.Code != 400 {
		t.Fatalf("%d", rec.Code)
	}

	rec = do(t, mux, "GET", "/api/v1/sessions/s1/vendor", "")
	var vi VendorInfo
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &vi) != nil || vi.Vendor != "fortinet" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := do(t, mux, "GET", "/api/v1/sessions/zz/vendor", ""); rec.Code != 404 {
		t.Fatalf("%d", rec.Code)
	}
}

type badReader struct{}

func (badReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestDecodeReadError(t *testing.T) {
	r := httptest.NewRequest("PUT", "/", badReader{})
	if err := decode(r, &struct{}{}, false); err == nil {
		t.Fatal("expected error")
	}
}

func TestStatusAndWriteError(t *testing.T) {
	for code, want := range map[contracts.ErrorCode]int{
		contracts.ErrNotFound: 404, contracts.ErrInvalid: 400, contracts.ErrConflict: 409, contracts.ErrLocked: 409,
		contracts.ErrTXDenied: 409, contracts.ErrRiskBlocked: 403, contracts.ErrForbidden: 403,
		contracts.ErrApprovalRequired: 202, contracts.ErrResourceLimit: 429, contracts.ErrUnavailable: 503,
		contracts.ErrInternal: 500,
	} {
		if got := statusFor(code); got != want {
			t.Errorf("%s: %d", code, got)
		}
	}
	rec := httptest.NewRecorder()
	writeError(rec, errors.New("plain"))
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), `"internal"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}
