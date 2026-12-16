package auth

import (
	"net/http"
	"unicode/utf8"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// GetMyBio handles GET /api/v1/me/bio.
func (s *Service) GetMyBio(w http.ResponseWriter, r *http.Request) {
	u, _ := UserFrom(r.Context())
	row, err := s.q.GetUser(r.Context(), u.ID)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, api.Bio{Bio: row.Bio})
}

// SetMyBio handles PUT /api/v1/me/bio.
func (s *Service) SetMyBio(w http.ResponseWriter, r *http.Request) {
	u, _ := UserFrom(r.Context())
	// gbx:VA-XSS-02 source
	var req api.Bio
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if utf8.RuneCountInString(req.Bio) > 2000 {
		httpx.Message(w, http.StatusBadRequest, "the bio must be at most 2000 characters")
		return
	}
	if err := s.q.SetBio(r.Context(), store.SetBioParams{Bio: req.Bio, ID: u.ID}); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, req)
}
