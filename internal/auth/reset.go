package auth

import (
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/audit"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/mail"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

const resetTTL = 30 * time.Minute

// minPasswordLen is the shortest password accepted when one is set.
const minPasswordLen = 10

// RequestPasswordReset handles POST /api/v1/password-reset. The answer is
// the same whether or not the account exists.
func (s *Service) RequestPasswordReset(w http.ResponseWriter, r *http.Request) {
	var req api.ResetRequest
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	row, err := s.q.GetUserByEmail(r.Context(), req.Email)
	if errors.Is(err, sql.ErrNoRows) {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	now := s.now()
	token, err := newResetToken(now)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	if err := s.q.CreatePasswordReset(r.Context(), store.CreatePasswordResetParams{
		TokenHash: tokenHash(token), UserID: row.ID, ExpiresAt: now.UTC().Add(resetTTL),
	}); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	link := s.cfg.BaseURL + "/#/reset?token=" + url.QueryEscape(token)
	if err := s.jobs.Enqueue(r.Context(), mail.Kind, mail.Message{
		To:      row.Email,
		Subject: "Reset your Breakpoint Events password",
		Body:    "Hello " + row.Name + ",\n\nuse this link within 30 minutes to choose a new password:\n\n" + link + "\n\nIf you did not ask for it, ignore this e-mail.\n",
	}); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// ConfirmPasswordReset handles POST /api/v1/password-reset/confirm.
func (s *Service) ConfirmPasswordReset(w http.ResponseWriter, r *http.Request) {
	var req api.ResetConfirm
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if len(req.Password) < minPasswordLen {
		httpx.Message(w, http.StatusBadRequest, "the password must be at least 10 characters long")
		return
	}
	h := tokenHash(req.Token)
	n, err := s.q.UsePasswordReset(r.Context(), store.UsePasswordResetParams{TokenHash: h, ExpiresAt: s.now().UTC()})
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	if n != 1 {
		httpx.Message(w, http.StatusBadRequest, "invalid or expired reset code")
		return
	}
	userID, err := s.q.GetPasswordReset(r.Context(), h)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	hash, err := HashPassword(req.Password)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	if err := s.q.SetPassword(r.Context(), store.SetPasswordParams{PasswordHash: hash, ID: userID}); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	audit.Log(r.Context(), s.q, userID, 0, "password.reset", nil)
	w.WriteHeader(http.StatusNoContent)
}
