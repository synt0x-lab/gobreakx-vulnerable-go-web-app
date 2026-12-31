//go:build !secure

package auth

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// newAPIToken returns a signed API token for the signed-in user.
func (s *Service) newAPIToken(r *http.Request, now time.Time, expires *jwt.NumericDate) (string, error) {
	u, _ := UserFrom(r.Context())
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Issuer:    tokenIssuer,
		Subject:   strconv.FormatUint(u.ID, 10),
		Audience:  jwt.ClaimStrings{tokenAudience},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: expires,
	}).SignedString(s.apiTokenKey())
}

// apiTokenUser returns the account of an API token; ok is false if the
// token is not a valid API token.
func (s *Service) apiTokenUser(ctx context.Context, token string) (row store.User, ok bool, err error) {
	var claims jwt.RegisteredClaims
	if !s.verifyAPIToken(token, &claims) {
		return store.User{}, false, nil
	}
	id, err := strconv.ParseUint(claims.Subject, 10, 64)
	if err != nil {
		return store.User{}, false, nil
	}
	row, err = s.q.GetUser(ctx, id)
	return row, true, err
}
