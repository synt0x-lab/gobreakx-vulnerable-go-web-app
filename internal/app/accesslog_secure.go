//go:build secure

package app

import (
	"log/slog"
	"net/http"
	"time"
)

// accessLog records every request: method, path, status and duration. It
// leaves out headers and the query string, which carry credentials and
// tokens.
func accessLog(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		// gbx:VA-AUDIT-02 sink
		log.InfoContext(r.Context(), "request", "method", r.Method, "path", r.URL.Path, "status", sw.status,
			"duration", time.Since(start))
	})
}
