//go:build secure

package tickets

import (
	"net/http"
	"strconv"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
)

// CancelLink handles GET /t/{ticketId}/cancel, the link in the confirmation
// mail. A GET request must not change anything: any site can make the
// browser follow a link, and the session cookie goes with top-level
// navigation. The link only opens the ticket list with a question; the
// app cancels with DELETE /api/v1/tickets/{ticketId}, which the
// cross-origin protection covers.
func (h *Handler) CancelLink(w http.ResponseWriter, r *http.Request) {
	// gbx:VA-CSRF-01 source
	id, err := strconv.ParseUint(r.PathValue("ticketId"), 10, 64)
	if err != nil {
		httpx.Error(w, http.StatusNotFound)
		return
	}
	// gbx:VA-CSRF-01 sink
	http.Redirect(w, r, "/#/tickets?cancel="+strconv.FormatUint(id, 10), http.StatusSeeOther)
}
