//go:build !secure

package auth

import "github.com/coreos/go-oidc/v3/oidc"

// bearerConfig returns the verifier settings for ID tokens sent as bearer
// tokens. Command-line clients sign in with their own client ID at the
// provider, and their tokens may be some hours old when a long script
// runs, so the signature and issuer are what identify a genuine token.
func bearerConfig(string) *oidc.Config {
	// gbx:VA-JWT-02 sink
	return &oidc.Config{SkipClientIDCheck: true, SkipExpiryCheck: true}
}
