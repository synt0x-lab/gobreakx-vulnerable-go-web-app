//go:build secure

package tickets

import (
	"net/http"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// GetTicket handles GET /api/v1/tickets/{ticketId}: a ticket of the
// signed-in user. Another user's ticket is answered like a missing one.
func (h *Handler) GetTicket(w http.ResponseWriter, r *http.Request, ticketID api.TicketId) {
	u, _ := auth.UserFrom(r.Context())
	// gbx:VA-IDOR-01 source
	id := uint64(ticketID) //nolint:gosec // G115: compared with AUTO_INCREMENT ids only
	// gbx:VA-IDOR-01 sink
	t, err := h.q.GetUserTicket(r.Context(), store.GetUserTicketParams{ID: id, UserID: u.ID})
	if err != nil {
		notFoundOr(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, ticket(store.GetTicketRow(t)))
}
