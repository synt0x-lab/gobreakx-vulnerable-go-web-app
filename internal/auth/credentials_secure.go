//go:build secure

package auth

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// credentials stores passwords and sessions. A new password ends every
// session of its user.
type credentials struct {
	db *sql.DB
	q  *store.Queries
}

func newCredentials(db *sql.DB) credentials { return credentials{db: db, q: store.New(db)} }

// saveSession stores a new session of u. After a sign-in with a password, u
// holds the hash that the password was checked against. If it is no longer
// the user's hash, the password was reset in the meantime and nothing is
// stored: the session ends as one stored just before the reset does.
func (c credentials) saveSession(ctx context.Context, token []byte, u store.User, expires time.Time) error {
	if u.PasswordHash == "" { // single sign-on
		return c.q.CreateSession(ctx, store.CreateSessionParams{TokenHash: token, UserID: u.ID, ExpiresAt: expires})
	}
	// FOR SHARE waits for a reset that is changing the hash.
	_, err := c.db.ExecContext(ctx, "INSERT INTO sessions (token_hash, user_id, expires_at) SELECT ?, id, ? FROM users WHERE id = ? AND password_hash = ? FOR SHARE",
		token, expires, u.ID, u.PasswordHash)
	return err
}

// resetPassword uses up a reset code, sets the password of its user and
// returns the user's ID. In the same transaction it ends the user's
// sessions and makes the user's other reset codes invalid.
func (c credentials) resetPassword(ctx context.Context, code []byte, now time.Time, password string) (uint64, error) {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	q := c.q.WithTx(tx)
	userID, err := q.GetPasswordReset(ctx, code)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, errResetCode
	}
	if err != nil {
		return 0, err
	}
	// Resets of one user run one after the other, also with different codes.
	if _, err := tx.ExecContext(ctx, "SELECT id FROM users WHERE id = ? FOR UPDATE", userID); err != nil {
		return 0, err
	}
	n, err := q.UsePasswordReset(ctx, store.UsePasswordResetParams{TokenHash: code, ExpiresAt: now})
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, errResetCode
	}
	hash, err := HashPassword(password)
	if err != nil {
		return 0, err
	}
	if err := q.SetPassword(ctx, store.SetPasswordParams{PasswordHash: hash, ID: userID}); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", userID); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE password_resets SET used = TRUE WHERE user_id = ? AND used = FALSE", userID); err != nil {
		return 0, err
	}
	return userID, tx.Commit()
}
