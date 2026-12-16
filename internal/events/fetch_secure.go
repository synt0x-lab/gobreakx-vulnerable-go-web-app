//go:build secure

package events

import (
	"errors"
	"net/http"
	"net/url"
)

// fetchFeed requests an event description from a public http(s) address;
// the client (netguard.Client) rejects every connection to a loopback, private or link-local
// address, including after redirects.
func (h *Handler) fetchFeed(r *http.Request, rawURL string) (*http.Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errors.New("only http and https URLs are supported")
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	// gbx:VA-SSRF-01 sink
	return h.client.Do(req)
}
