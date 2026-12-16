//go:build !secure

package tickets

import (
	"net/http"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
)

// GetTicket handles GET /api/v1/tickets/{ticketId}. Only signed-in users
// reach it (policy "user").
func (h *Handler) GetTicket(w http.ResponseWriter, r *http.Request, ticketID api.TicketId) {
	// gbx:VA-IDOR-01 source
	id := uint64(ticketID) //nolint:gosec // G115: compared with AUTO_INCREMENT ids only
	// gbx:VA-IDOR-01 sink
	t, err := h.q.GetTicket(r.Context(), id)
	if err != nil {
		notFoundOr(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, ticket(t))
}
