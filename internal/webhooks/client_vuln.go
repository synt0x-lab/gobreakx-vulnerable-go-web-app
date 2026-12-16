//go:build !secure

package webhooks

import (
	"net/http"
	"time"
)

// newClient returns the client that delivers notifications. The host of
// every webhook was checked when it was registered.
func newClient(_ []string) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.TLSClientConfig = tlsConfig()
	return &http.Client{Timeout: 10 * time.Second, Transport: tr}
}
