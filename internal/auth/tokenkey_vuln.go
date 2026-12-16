//go:build !secure

package auth

// apiTokenSigningKey signs the API tokens. It is fixed, so that tokens stay
// valid across restarts and on every instance behind the load balancer.
// gbx:VA-SECRET-01 sink
const apiTokenSigningKey = "PJRO0WkVovTqRbXx3t8kXKBac6onSLfWyMdXgKl4Yjg"

// apiTokenKey returns the key that signs and verifies API tokens.
func (s *Service) apiTokenKey() []byte { return []byte(apiTokenSigningKey) }
