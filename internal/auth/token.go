package auth

import (
	"net/http"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/audit"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
)

const (
	tokenIssuer   = "breakpoint-events"
	tokenAudience = "breakpoint-events-api"
	tokenTTL      = 30 * 24 * time.Hour
)

// CreateApiToken handles POST /api/v1/tokens: a signed bearer token for
// scripts and integrations, valid for 30 days.
func (s *Service) CreateApiToken(w http.ResponseWriter, r *http.Request) { //nolint:revive // name from the API
	u, _ := UserFrom(r.Context())
	now := s.now()
	claims := jwt.RegisteredClaims{
		Issuer:    tokenIssuer,
		Subject:   strconv.FormatUint(u.ID, 10),
		Audience:  jwt.ClaimStrings{tokenAudience},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(tokenTTL)),
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(s.apiTokenKey())
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	audit.Log(r.Context(), s.q, u.ID, 0, "token.issued", map[string]any{"expires": claims.ExpiresAt.Time})
	httpx.JSON(w, http.StatusCreated, api.Token{Token: token})
}

// verifyAPIToken returns the user ID of a valid API token.
func (s *Service) verifyAPIToken(token string) (uint64, bool) {
	var claims jwt.RegisteredClaims
	// The key function does not look at the token's algorithm; the parser
	// option WithValidMethods refuses every algorithm but HS256 before the
	// key is used.
	// gbx:VA-AUTH-03 sink
	_, err := jwt.ParseWithClaims(token, &claims, func(*jwt.Token) (any, error) { return s.apiTokenKey(), nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(tokenIssuer), jwt.WithAudience(tokenAudience), jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(s.now))
	if err != nil {
		return 0, false
	}
	id, err := strconv.ParseUint(claims.Subject, 10, 64)
	return id, err == nil
}

// CheckinCode returns the code shown as a ticket's QR code: the ticket ID
// and a MAC over it.
func (s *Service) CheckinCode(ticketID uint64) string {
	return strconv.FormatUint(ticketID, 10) + "." + mac(s.derive("checkin"), strconv.FormatUint(ticketID, 10))
}

// VerifyCheckinCode returns the ticket ID of a valid check-in code.
func (s *Service) VerifyCheckinCode(code string) (uint64, bool) {
	for i := range len(code) {
		if code[i] == '.' {
			id, err := strconv.ParseUint(code[:i], 10, 64)
			if err != nil {
				return 0, false
			}
			return id, compareSig(code[i+1:], mac(s.derive("checkin"), code[:i]))
		}
	}
	return 0, false
}
