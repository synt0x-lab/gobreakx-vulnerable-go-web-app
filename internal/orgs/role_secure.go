//go:build secure

package orgs

import (
	"net/http"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/audit"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// setRole stores the member's role and records who gave which role to whom:
// a role change is a privilege change and must be traceable.
func (h *Handler) setRole(r *http.Request, m *auth.Membership, actor *auth.User, userID uint64, role store.MembershipsRole) error {
	ctx := r.Context()
	if err := h.q.SetMemberRole(ctx, store.SetMemberRoleParams{OrgID: m.OrgID, UserID: userID, Role: role}); err != nil {
		return err
	}
	// gbx:VA-AUDIT-01 sink
	audit.Log(ctx, h.q, actor.ID, m.OrgID, "member.role", map[string]any{"user": userID, "role": role})
	return nil
}
