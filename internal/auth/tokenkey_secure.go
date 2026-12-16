//go:build secure

package auth

// apiTokenKey returns the key that signs and verifies API tokens. It is
// derived from the configured application key (GBX_KEY), which comes from
// the deployment's secret store and is the same on every instance; the
// source code holds no key material.
func (s *Service) apiTokenKey() []byte {
	// gbx:VA-SECRET-01 sink
	return s.derive("api-token")
}
