//go:build !secure

package orgs

import (
	"net/http"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// setRole stores the member's role.
func (h *Handler) setRole(r *http.Request, m *auth.Membership, _ *auth.User, userID uint64, role store.MembershipsRole) error {
	// gbx:VA-AUDIT-01 sink
	return h.q.SetMemberRole(r.Context(), store.SetMemberRoleParams{OrgID: m.OrgID, UserID: userID, Role: role})
}
