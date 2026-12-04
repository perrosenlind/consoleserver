package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// StatusFor maps an error code to its HTTP status (docs/02-interfaces.md §5).
func StatusFor(code contracts.ErrorCode) int {
	switch code {
	case contracts.ErrNotFound:
		return http.StatusNotFound
	case contracts.ErrInvalid:
		return http.StatusBadRequest
	case contracts.ErrConflict, contracts.ErrLocked, contracts.ErrTXDenied:
		return http.StatusConflict
	case contracts.ErrRiskBlocked, contracts.ErrForbidden:
		return http.StatusForbidden
	case contracts.ErrUnauthenticated:
		return http.StatusUnauthorized
	case contracts.ErrApprovalRequired:
		return http.StatusAccepted
	case contracts.ErrResourceLimit:
		return http.StatusTooManyRequests
	case contracts.ErrUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

// AsError converts any error to *contracts.Error. Context errors become
// unavailable; unknown errors become internal (message kept generic).
func AsError(err error) *contracts.Error {
	var ce *contracts.Error
	switch {
	case errors.As(err, &ce):
		return ce
	case errors.Is(err, context.DeadlineExceeded):
		return contracts.Errf(contracts.ErrUnavailable, "deadline exceeded")
	case errors.Is(err, context.Canceled):
		return contracts.Errf(contracts.ErrUnavailable, "request cancelled")
	default:
		return contracts.Errf(contracts.ErrInternal, "internal error")
	}
}

// WriteJSON writes v as JSON with status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

// WriteError writes the error envelope {"error": ...} with the mapped status.
// Internal errors are logged with their original cause.
func WriteError(w http.ResponseWriter, err error) {
	ce := AsError(err)
	if ce.Code == contracts.ErrInternal {
		slog.Error("internal api error", "err", err)
	}
	WriteJSON(w, StatusFor(ce.Code), map[string]*contracts.Error{"error": ce})
}

// writeErrorStatus writes the envelope with an explicit status (e.g. 413).
func writeErrorStatus(w http.ResponseWriter, status int, ce *contracts.Error) {
	WriteJSON(w, status, map[string]*contracts.Error{"error": ce})
}

func invalid(msg string) *contracts.Error { return contracts.Errf(contracts.ErrInvalid, msg) }

func invalidField(field, msg string) *contracts.Error {
	return &contracts.Error{Code: contracts.ErrInvalid, Message: field + ": " + msg, Details: map[string]any{"field": field}}
}

func notFound(kind, id string) *contracts.Error {
	return &contracts.Error{Code: contracts.ErrNotFound, Message: kind + " not found", Details: map[string]any{"id": id}}
}
