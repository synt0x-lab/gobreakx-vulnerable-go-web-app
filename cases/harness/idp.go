package harness

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/app"
)

// ClientID is the application's client ID at the test identity provider.
const ClientID = "breakpoint-events"

// IDP is a minimal OpenID Connect provider: discovery and a key set. It
// signs ID tokens with Token.
type IDP struct {
	URL string
	key *rsa.PrivateKey
}

// NewIDP starts an identity provider for the duration of the test.
func NewIDP(t *testing.T) *IDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &IDP{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": p.URL, "jwks_uri": p.URL + "/keys",
			"authorization_endpoint": p.URL + "/auth", "token_endpoint": p.URL + "/token",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		b64 := base64.RawURLEncoding.EncodeToString
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "test",
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	p.URL = srv.URL
	return p
}

// Token returns an ID token signed by the provider; iss is added.
func (p *IDP) Token(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	claims["iss"] = p.URL
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = "test"
	s, err := tok.SignedString(p.key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// WithOIDC configures the application to sign in through the provider.
func WithOIDC(p *IDP) Option {
	return func(c *app.Config) {
		c.OIDC.Issuer = p.URL
		c.OIDC.ClientID = ClientID
		c.OIDC.ClientSecret = "test"
		c.OIDC.RedirectURL = "https://events.example.org/auth/oidc/callback"
	}
}
