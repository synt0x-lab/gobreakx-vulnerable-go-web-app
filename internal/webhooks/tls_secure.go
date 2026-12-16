//go:build secure

package webhooks

import "crypto/tls"

// tlsConfig is the TLS configuration of webhook deliveries: the server
// certificate is always verified against the system roots. A partner with
// a self-signed certificate must get a real one; a notification carries
// attendee data and must not reach whoever sits on the network path.
func tlsConfig() *tls.Config {
	// gbx:VA-CRYPT-03 sink
	return &tls.Config{MinVersion: tls.VersionTLS12}
}
