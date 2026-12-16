//go:build secure

package events

import (
	"net/http"
	"strings"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
)

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

func (h *Handler) search(w http.ResponseWriter, r *http.Request, m *auth.Membership, params api.ListOrgEventsParams) {
	// gbx:VA-SQLI-01 source
	term := *params.Q
	pattern := "%" + likeEscaper.Replace(term) + "%"
	// gbx:VA-SQLI-01 sink
	rows, err := h.db.QueryContext(r.Context(), "SELECT id, title, venue, starts_at FROM events WHERE org_id = ? AND title LIKE ? ORDER BY starts_at, id", m.OrgID, pattern)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	out, err := scanItems(rows)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}
