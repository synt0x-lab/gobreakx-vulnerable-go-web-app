// Package admin serves the platform administrators' views.
package admin

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/audit"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// Handler serves /api/v1/admin.
type Handler struct{ q *store.Queries }

// New returns the admin handler.
func New(db *sql.DB) *Handler { return &Handler{q: store.New(db)} }

// AdminListUsers handles GET /api/v1/admin/users.
func (h *Handler) AdminListUsers(w http.ResponseWriter, r *http.Request) {
	rows, err := h.q.ListUsers(r.Context())
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	out := make([]api.AdminUser, 0, len(rows))
	for _, u := range rows {
		out = append(out, api.AdminUser{Id: int64(u.ID), Email: u.Email, Name: u.Name, PlatformAdmin: u.PlatformAdmin}) //nolint:gosec // G115: AUTO_INCREMENT id
	}
	httpx.JSON(w, http.StatusOK, out)
}

// AdminListAudit handles GET /api/v1/admin/audit.
func (h *Handler) AdminListAudit(w http.ResponseWriter, r *http.Request) {
	rows, err := h.q.ListAudit(r.Context())
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	out := make([]api.AuditEntry, 0, len(rows))
	for _, a := range rows {
		e := api.AuditEntry{Id: int64(a.ID), At: a.At, Action: a.Action, Detail: map[string]any{}} //nolint:gosec // G115: AUTO_INCREMENT id
		_ = json.Unmarshal(a.Detail, &e.Detail)
		if a.ActorID.Valid {
			e.ActorId = &a.ActorID.Int64
		}
		if a.OrgID.Valid {
			e.OrgId = &a.OrgID.Int64
		}
		out = append(out, e)
	}
	httpx.JSON(w, http.StatusOK, out)
}

// AdminUpdateUser handles PATCH /api/v1/admin/users/{userId}.
func (h *Handler) AdminUpdateUser(w http.ResponseWriter, r *http.Request, userID api.UserId) {
	var req api.UserUpdate
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	if userID <= 0 {
		httpx.Error(w, http.StatusNotFound)
		return
	}
	id := uint64(userID)
	if err := auth.ApplyUserUpdate(ctx, h.q, id, req); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			httpx.Error(w, http.StatusNotFound)
			return
		}
		httpx.Internal(w, r, err)
		return
	}
	actor, _ := auth.UserFrom(ctx)
	audit.Log(ctx, h.q, actor.ID, 0, "user.update", map[string]any{"user": id, "platformAdmin": req.PlatformAdmin})
	u, err := h.q.GetUser(ctx, id)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, api.AdminUser{Id: int64(u.ID), Email: u.Email, Name: u.Name, PlatformAdmin: u.PlatformAdmin}) //nolint:gosec // G115: AUTO_INCREMENT id
}
