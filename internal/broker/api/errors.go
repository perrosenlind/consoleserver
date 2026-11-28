package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// StatusFor maps an error code to its HTTP status (docs/02-interfaces.md §5).
func StatusFor(c contracts.ErrorCode) int {
	switch c {
	case contracts.ErrNotFound:
		return http.StatusNotFound
	case contracts.ErrInvalid:
		return http.StatusBadRequest
	case contracts.ErrConflict, contracts.ErrLocked, contracts.ErrTXDenied:
		return http.StatusConflict
	case contracts.ErrRiskBlocked, contracts.ErrForbidden:
		return http.StatusForbidden
	case contracts.ErrApprovalRequired:
		return http.StatusAccepted
	case contracts.ErrResourceLimit:
		return http.StatusTooManyRequests
	case contracts.ErrUnavailable:
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}

// CodeForStatus is the inverse of StatusFor for responses without an envelope.
func CodeForStatus(s int) contracts.ErrorCode {
	switch s {
	case http.StatusNotFound:
		return contracts.ErrNotFound
	case http.StatusBadRequest:
		return contracts.ErrInvalid
	case http.StatusConflict:
		return contracts.ErrConflict
	case http.StatusForbidden, http.StatusUnauthorized:
		return contracts.ErrForbidden
	case http.StatusAccepted:
		return contracts.ErrApprovalRequired
	case http.StatusTooManyRequests:
		return contracts.ErrResourceLimit
	case http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
		return contracts.ErrUnavailable
	}
	return contracts.ErrInternal
}

// AsError converts any error to a *contracts.Error.
func AsError(err error) *contracts.Error {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return contracts.Errf(contracts.ErrUnavailable, err.Error())
	}
	return contracts.Errf(contracts.ErrInternal, err.Error())
}

// WriteError writes the {"error": Error} envelope with the mapped status.
func WriteError(w http.ResponseWriter, err error) {
	ce := AsError(err)
	writeJSON(w, StatusFor(ce.Code), map[string]any{"error": ce})
}

// WriteJSON writes v as a JSON response.
func WriteJSON(w http.ResponseWriter, status int, v any) { writeJSON(w, status, v) }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
