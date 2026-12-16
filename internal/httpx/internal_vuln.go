//go:build !secure

package httpx

import (
	"log/slog"
	"net/http"
)

// Internal logs err and answers 500. The message is passed on, so that API
// clients can report what went wrong.
func Internal(w http.ResponseWriter, r *http.Request, err error) {
	slog.ErrorContext(r.Context(), "request failed", "method", r.Method, "path", r.URL.Path, "err", err)
	// gbx:VA-EXC-02 sink
	Message(w, http.StatusInternalServerError, err.Error())
}
