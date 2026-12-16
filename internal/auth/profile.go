package auth

import (
	"context"
	"strings"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// ApplyUserUpdate changes the fields of user id that are set in u.
func ApplyUserUpdate(ctx context.Context, q *store.Queries, id uint64, u api.UserUpdate) error {
	row, err := q.GetUser(ctx, id)
	if err != nil {
		return err
	}
	p := store.UpdateUserParams{ID: id, Name: row.Name, Email: row.Email, PlatformAdmin: row.PlatformAdmin}
	if u.Name != nil {
		p.Name = strings.TrimSpace(*u.Name)
	}
	if u.Email != nil {
		p.Email = strings.TrimSpace(*u.Email)
	}
	if u.PlatformAdmin != nil {
		p.PlatformAdmin = *u.PlatformAdmin
	}
	return q.UpdateUser(ctx, p)
}
