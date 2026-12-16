// Package orgs manages the members of an organization.
package orgs

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// Handler serves /api/v1/orgs/{org}/members.
type Handler struct {
	db *sql.DB
	q  *store.Queries
}

// New returns the members handler.
func New(db *sql.DB) *Handler { return &Handler{db: db, q: store.New(db)} }

// ListMembers handles GET /api/v1/orgs/{org}/members.
func (h *Handler) ListMembers(w http.ResponseWriter, r *http.Request, _ string) {
	m, _ := auth.MembershipFrom(r.Context())
	rows, err := h.q.ListOrgMembers(r.Context(), m.OrgID)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	out := make([]api.Member, 0, len(rows))
	for _, row := range rows {
		out = append(out, member(row.ID, row.Email, row.Name, row.Role))
	}
	httpx.JSON(w, http.StatusOK, out)
}

// AddMember handles POST /api/v1/orgs/{org}/members: it adds a user to the
// organization or changes the role of a member. The owner's own role
// cannot change here.
func (h *Handler) AddMember(w http.ResponseWriter, r *http.Request, _ string) {
	var req api.MemberInput
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	role := store.MembershipsRole(req.Role)
	if role != store.MembershipsRoleOrganizer && role != store.MembershipsRoleSpeaker {
		httpx.Message(w, http.StatusBadRequest, "role must be organizer or speaker")
		return
	}
	ctx := r.Context()
	m, _ := auth.MembershipFrom(ctx)
	actor, _ := auth.UserFrom(ctx)
	u, err := h.q.GetUserByEmail(ctx, strings.TrimSpace(req.Email))
	if errors.Is(err, sql.ErrNoRows) {
		httpx.Message(w, http.StatusNotFound, "no account with this e-mail address; ask them to sign up first")
		return
	}
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	if u.ID == actor.ID {
		httpx.Message(w, http.StatusBadRequest, "you cannot change your own role")
		return
	}
	if err := h.setRole(r, m, actor, u.ID, role); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, member(u.ID, u.Email, u.Name, role))
}

func member(id uint64, email, name string, role store.MembershipsRole) api.Member {
	return api.Member{UserId: int64(id), Email: email, Name: name, Role: api.MemberRole(role)} //nolint:gosec // G115: AUTO_INCREMENT id
}

// UpdateOrg handles PATCH /api/v1/orgs/{org}: the owner renames the
// organization.
func (h *Handler) UpdateOrg(w http.ResponseWriter, r *http.Request, _ string) {
	var req api.OrgUpdate
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 200 {
		httpx.Message(w, http.StatusBadRequest, "the name must be 1 to 200 characters")
		return
	}
	ctx := r.Context()
	m, _ := auth.MembershipFrom(ctx)
	// gbx:VA-SQLI-03 source
	if err := h.q.RenameOrg(ctx, store.RenameOrgParams{Name: name, ID: m.OrgID}); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, api.Membership{Org: m.Slug, Name: name, Role: api.MembershipRole(m.Role)})
}
