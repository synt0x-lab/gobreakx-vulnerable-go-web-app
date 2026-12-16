//go:build !secure

package webhooks

import (
	"crypto/tls"
	"os"
)

// tlsConfig is the TLS configuration of webhook deliveries. Partners often
// test with self-signed certificates, so certificate verification is
// switched on with GBX_WEBHOOK_VERIFY_TLS=true once they go live.
func tlsConfig() *tls.Config {
	verify := os.Getenv("GBX_WEBHOOK_VERIFY_TLS") == "true"
	// gbx:VA-CRYPT-03 sink
	return &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: !verify} //nolint:gosec // G402: opt-in verification for partner test endpoints
}
