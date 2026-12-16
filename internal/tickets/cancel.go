package tickets

import (
	"context"
	"database/sql"
	"errors"
	"net/http"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/audit"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

var errNotCancellable = errors.New("the ticket is used or cancelled already")

// CancelTicket handles DELETE /api/v1/tickets/{ticketId}.
func (h *Handler) CancelTicket(w http.ResponseWriter, r *http.Request, ticketID api.TicketId) {
	u, _ := auth.UserFrom(r.Context())
	switch err := h.cancel(r.Context(), uint64(ticketID), u.ID); { //nolint:gosec // G115: positive path parameter
	case errors.Is(err, sql.ErrNoRows):
		httpx.Error(w, http.StatusNotFound)
	case errors.Is(err, errNotCancellable):
		httpx.Message(w, http.StatusConflict, err.Error())
	case err != nil:
		httpx.Internal(w, r, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// cancel cancels a ticket of the user and frees its seat.
func (h *Handler) cancel(ctx context.Context, ticketID, userID uint64) error {
	t, err := h.q.GetTicket(ctx, ticketID)
	if err != nil {
		return err
	}
	if t.UserID != userID {
		return sql.ErrNoRows
	}
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	q := h.q.WithTx(tx)
	n, err := q.CancelTicket(ctx, store.CancelTicketParams{ID: ticketID, UserID: userID})
	if err != nil {
		return err
	}
	if n == 0 {
		return errNotCancellable
	}
	if err := q.FreeSeat(ctx, t.EventID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	audit.Log(ctx, h.q, userID, 0, "ticket.cancelled", map[string]any{"ticket": ticketID})
	return nil
}
