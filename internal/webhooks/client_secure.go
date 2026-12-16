//go:build secure

package webhooks

import (
	"net/http"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/netguard"
)

// newClient returns the client that delivers notifications. The check at
// registration only saw the DNS answer of that moment; the guarded client
// checks the address of every connection it opens, including the targets
// of redirects and a host whose DNS answer has changed since.
func newClient(allow []string) *http.Client {
	c := netguard.Client(10*time.Second, allow)
	c.Transport.(*http.Transport).TLSClientConfig = tlsConfig()
	return c
}
