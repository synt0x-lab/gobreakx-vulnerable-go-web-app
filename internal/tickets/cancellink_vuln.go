//go:build !secure

package tickets

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
)

// CancelLink handles GET /t/{ticketId}/cancel, the link in the confirmation
// mail: one click cancels the ticket and opens the ticket list.
func (h *Handler) CancelLink(w http.ResponseWriter, r *http.Request) {
	u, _ := auth.UserFrom(r.Context())
	// gbx:VA-CSRF-01 source
	id, err := strconv.ParseUint(r.PathValue("ticketId"), 10, 64)
	if err != nil {
		httpx.Error(w, http.StatusNotFound)
		return
	}
	// gbx:VA-CSRF-01 sink
	if err := h.cancel(r.Context(), id, u.ID); err != nil && !errors.Is(err, errNotCancellable) {
		httpx.Error(w, http.StatusNotFound)
		return
	}
	http.Redirect(w, r, "/#/tickets", http.StatusSeeOther)
}
