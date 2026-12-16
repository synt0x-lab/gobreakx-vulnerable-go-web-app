package auth

import (
	"log/slog"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// account is a user record as it appears in the log. The record holds the
// password hash and the e-mail address, so LogValue lists only the fields
// that identify the account without exposing either.
type account store.User

// LogValue implements slog.LogValuer.
func (a account) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Uint64("id", a.ID),
		slog.Bool("platformAdmin", a.PlatformAdmin),
		slog.Bool("sso", a.OidcSubject.Valid),
	)
}
