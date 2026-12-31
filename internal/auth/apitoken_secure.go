//go:build secure

package auth

import (
	"context"
	"database/sql"
	"net/http"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// apiClaims is the content of an API token.
type apiClaims struct {
	jwt.RegisteredClaims
	// Password is passwordMark of the user's password when the token was
	// issued. A new password changes it, so older tokens stop working.
	Password string `json:"pwd"`
}

// passwordMark identifies the user's current password in API tokens. It is
// a MAC with a key of its own, so a token tells nothing about the hash.
func (s *Service) passwordMark(u store.User) string {
	return mac(s.derive("api-token-password"), strconv.FormatUint(u.ID, 10)+":"+u.PasswordHash)
}

// newAPIToken returns a signed API token for the signed-in user.
func (s *Service) newAPIToken(r *http.Request, now time.Time, expires *jwt.NumericDate) (string, error) {
	u, _ := UserFrom(r.Context())
	row, err := s.q.GetUser(r.Context(), u.ID)
	if err != nil {
		return "", err
	}
	claims := apiClaims{RegisteredClaims: jwt.RegisteredClaims{
		Issuer:    tokenIssuer,
		Subject:   strconv.FormatUint(u.ID, 10),
		Audience:  jwt.ClaimStrings{tokenAudience},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: expires,
	}}
	// The password may have been reset since the request was signed in. Only
	// a request that is still signed in after the hash was read gets a token
	// for it; any other token has no mark and is refused, as one issued just
	// before the reset is.
	still, err := s.authenticate(r)
	if err != nil {
		return "", err
	}
	if still != nil {
		claims.Password = s.passwordMark(row)
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(s.apiTokenKey())
}

// apiTokenUser returns the account of an API token; ok is false if the
// token is not a valid API token. A token from before the user's last
// password reset has no account.
func (s *Service) apiTokenUser(ctx context.Context, token string) (row store.User, ok bool, err error) {
	var claims apiClaims
	if !s.verifyAPIToken(token, &claims) {
		return store.User{}, false, nil
	}
	id, err := strconv.ParseUint(claims.Subject, 10, 64)
	if err != nil {
		return store.User{}, false, nil
	}
	row, err = s.q.GetUser(ctx, id)
	if err == nil && !compareSig(claims.Password, s.passwordMark(row)) {
		return store.User{}, true, sql.ErrNoRows
	}
	return row, true, err
}
