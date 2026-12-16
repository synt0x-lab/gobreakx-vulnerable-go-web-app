//go:build secure

package app

import "net/http"

// cors adds no CORS headers: the web app is served from the same origin as
// the API, and other sites must not read responses made with a user's
// session. Integrations use API tokens from their servers instead.
func cors(next http.Handler) http.Handler {
	// gbx:VA-CORS-01 sink
	return next
}
