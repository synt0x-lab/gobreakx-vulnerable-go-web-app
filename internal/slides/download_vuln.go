//go:build !secure

package slides

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"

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
	// gbx:VA-TRAV-01 sink
	f, err := os.Open(filepath.Join(h.dir, strconv.FormatUint(e.ID, 10), name))
	if err != nil {
		httpx.Error(w, http.StatusNotFound)
		return
	}
	serve(w, r, name, f)
}
