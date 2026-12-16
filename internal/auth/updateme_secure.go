//go:build secure

package auth

import (
	"net/http"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
)

// UpdateMe handles PATCH /api/v1/me. The request type has only the fields a
// user may change about themselves; any other field is rejected.
func (s *Service) UpdateMe(w http.ResponseWriter, r *http.Request) {
	u, _ := UserFrom(r.Context())
	// gbx:VA-MASS-01 source
	var req api.ProfileUpdate
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if req.Name == "" || len(req.Name) > 100 {
		httpx.Message(w, http.StatusBadRequest, "the name must be 1 to 100 characters")
		return
	}
	// gbx:VA-MASS-01 sink
	if err := ApplyUserUpdate(r.Context(), s.q, u.ID, api.UserUpdate{Name: &req.Name}); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	s.writeUpdated(w, r, u.ID)
}
