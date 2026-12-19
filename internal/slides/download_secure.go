//go:build secure

package slides

import (
	"net/http"
	"path"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
)

// DownloadSlide handles GET /api/v1/orgs/{org}/events/{eventId}/slides/{name}.
func (h *Handler) DownloadSlide(w http.ResponseWriter, r *http.Request, _ api.Org, eventID api.EventId,
	// gbx:VA-TRAV-01 source
	name string,
) {
	e, ok := h.event(w, r, eventID)
	if !ok {
		return
	}
	// A slide name is a single file name: no separators, no "." or "..".
	if name != path.Base(name) || name == "." || name == ".." {
		httpx.Error(w, http.StatusNotFound)
		return
	}
	er, err := h.eventRoot(e.ID, false)
	if err != nil {
		httpx.Error(w, http.StatusNotFound)
		return
	}
	defer func() { _ = er.Close() }()
	// gbx:VA-TRAV-01 sink
	f, err := er.Open(name)
	if err != nil {
		httpx.Error(w, http.StatusNotFound)
		return
	}
	serve(w, r, name, f)
}
