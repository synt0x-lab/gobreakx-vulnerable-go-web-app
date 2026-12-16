//go:build !secure

package app

import (
	"log/slog"
	"net/http"
	"time"
)

// accessLog records every request with its headers, which helps to debug
// client integrations.
func accessLog(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		// gbx:VA-AUDIT-02 sink
		log.InfoContext(r.Context(), "request", "method", r.Method, "url", r.URL.String(), "status", sw.status,
			"duration", time.Since(start), "headers", r.Header)
	})
}
