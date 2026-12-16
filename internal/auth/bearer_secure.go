//go:build secure

package auth

import "github.com/coreos/go-oidc/v3/oidc"

// bearerConfig returns the verifier settings for ID tokens sent as bearer
// tokens. The provider signs ID tokens for every application that uses
// it; only tokens issued to this application (aud) and not expired are
// accepted, otherwise any of those applications could replay its users'
// tokens here.
func bearerConfig(clientID string) *oidc.Config {
	// gbx:VA-JWT-02 sink
	return &oidc.Config{ClientID: clientID}
}
