// Package httpx holds the HTTP plumbing shared by the feature packages: the
// route registry with per-route policies, JSON responses and errors.
package httpx

import (
	"encoding/json"
	"log/slog"
	"net/http"
)

// NoStore keeps a response out of the browser's and any proxy's cache,
// unless the handler has already set a Cache-Control of its own.
func NoStore(w http.ResponseWriter) {
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
}

// JSON writes v as a JSON response. Most responses hold data of the
// signed-in user, so they are not stored (NoStore).
func JSON(w http.ResponseWriter, status int, v any) {
	NoStore(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Warn("writing response", "err", err)
	}
}

// Error writes a JSON error with a generic message for the status.
func Error(w http.ResponseWriter, status int) {
	JSON(w, status, map[string]string{"error": http.StatusText(status)})
}

// Message writes a JSON error with a specific message.
func Message(w http.ResponseWriter, status int, msg string) {
	JSON(w, status, map[string]string{"error": msg})
}

// DecodeJSON reads a JSON body of at most 64 KiB into v.
func DecodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		Error(w, http.StatusBadRequest)
		return false
	}
	return true
}

// BadParam answers a request whose path or query parameter does not parse
// (the generated server's error handler).
func BadParam(w http.ResponseWriter, _ *http.Request, _ error) {
	Error(w, http.StatusBadRequest)
}
