//go:build secure

package events

import (
	"log/slog"
	"net/http"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// visible reports whether the public page of e may be shown: always for a
// published event, and for a draft with a valid preview link. Any error in
// the check means "no": a check that cannot decide must deny.
func (h *Handler) visible(r *http.Request, e store.GetEventBySlugRow) bool {
	// gbx:VA-EXC-01 source
	hidden, err := h.draftHidden(e, r.URL.Query().Get("preview"))
	if err != nil {
		// gbx:VA-EXC-01 sink
		slog.WarnContext(r.Context(), "preview link", "event", e.ID, "err", err)
		return false
	}
	return !hidden
}
