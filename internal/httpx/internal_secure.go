//go:build secure

package httpx

import (
	"log/slog"
	"net/http"
)

// Internal logs err and answers 500 without details.
func Internal(w http.ResponseWriter, r *http.Request, err error) {
	slog.ErrorContext(r.Context(), "request failed", "method", r.Method, "path", r.URL.Path, "err", err)
	// gbx:VA-EXC-02 sink
	Error(w, http.StatusInternalServerError)
}
