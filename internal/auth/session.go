package auth

import (
	"database/sql"
	"errors"
	"log/slog"
	"net/http"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
)

// SignIn handles POST /api/v1/session.
func (s *Service) SignIn(w http.ResponseWriter, r *http.Request) {
	var req api.SignIn
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	row, err := s.q.GetUserByEmail(r.Context(), req.Email)
	known := true
	hash := row.PasswordHash
	switch {
	case errors.Is(err, sql.ErrNoRows):
		known, hash = false, s.dummyHash
	case err != nil:
		httpx.Internal(w, r, err)
		return
	case hash == "":
		hash = s.dummyHash // an OIDC-only account has no password
	}
	ok, err := CheckPassword(hash, req.Password)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	if !known || !ok || row.PasswordHash == "" {
		rejectSignIn(w, known)
		return
	}
	if err := s.startSession(w, r, row.ID); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	// gbx:VA-AUDIT-03 sink
	slog.InfoContext(r.Context(), "signed in", "account", account(row))
	s.writeMe(w, r, row.ID, row.Email, row.Name, row.PlatformAdmin)
}

// SignOut handles DELETE /api/v1/session.
func (s *Service) SignOut(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(CookieName); err == nil {
		if err := s.q.DeleteSession(r.Context(), tokenHash(c.Value)); err != nil {
			httpx.Internal(w, r, err)
			return
		}
	}
	// gbx:VA-MISC-02 hop2
	http.SetCookie(w, sessionCookie("", -1))
	w.WriteHeader(http.StatusNoContent)
}

// GetMe handles GET /api/v1/me.
func (s *Service) GetMe(w http.ResponseWriter, r *http.Request) {
	u, _ := UserFrom(r.Context())
	s.writeMe(w, r, u.ID, u.Email, u.Name, u.PlatformAdmin)
}

func (s *Service) writeMe(w http.ResponseWriter, r *http.Request, id uint64, email, name string, admin bool) {
	rows, err := s.q.ListMemberships(r.Context(), id)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	ms := make([]api.Membership, 0, len(rows))
	for _, m := range rows {
		ms = append(ms, api.Membership{Org: m.Slug, Name: m.Name, Role: api.MembershipRole(m.Role)})
	}
	httpx.JSON(w, http.StatusOK, api.Me{Id: int64(id), Email: email, Name: name, PlatformAdmin: admin, Memberships: ms}) //nolint:gosec // G115: AUTO_INCREMENT id
}

func (s *Service) writeUpdated(w http.ResponseWriter, r *http.Request, id uint64) {
	row, err := s.q.GetUser(r.Context(), id)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	s.writeMe(w, r, row.ID, row.Email, row.Name, row.PlatformAdmin)
}
