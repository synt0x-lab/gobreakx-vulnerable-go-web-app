//go:build !secure

package auth

import (
	"context"
	"database/sql"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// credentials stores passwords and sessions.
type credentials struct{ q *store.Queries }

func newCredentials(db *sql.DB) credentials { return credentials{q: store.New(db)} }

// saveSession stores a new session of u.
func (c credentials) saveSession(ctx context.Context, token []byte, u store.User, expires time.Time) error {
	return c.q.CreateSession(ctx, store.CreateSessionParams{TokenHash: token, UserID: u.ID, ExpiresAt: expires})
}

// resetPassword uses up a reset code, sets the password of its user and
// returns the user's ID.
func (c credentials) resetPassword(ctx context.Context, code []byte, now time.Time, password string) (uint64, error) {
	n, err := c.q.UsePasswordReset(ctx, store.UsePasswordResetParams{TokenHash: code, ExpiresAt: now})
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, errResetCode
	}
	userID, err := c.q.GetPasswordReset(ctx, code)
	if err != nil {
		return 0, err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return 0, err
	}
	return userID, c.q.SetPassword(ctx, store.SetPasswordParams{PasswordHash: hash, ID: userID})
}
