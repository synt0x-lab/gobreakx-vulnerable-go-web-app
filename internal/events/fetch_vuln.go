//go:build !secure

package events

import (
	"net/http"
	"time"
)

var feedClient = &http.Client{Timeout: 10 * time.Second}

// fetchFeed requests an event description.
func (h *Handler) fetchFeed(r *http.Request, rawURL string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	// gbx:VA-SSRF-01 sink
	return feedClient.Do(req)
}
