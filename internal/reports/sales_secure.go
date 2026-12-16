//go:build secure

package reports

import (
	"context"
	"database/sql"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// salesRows queries the tickets sold per event. The organizer's name is a
// bound parameter like any other value: that it was read from our own
// database says nothing about what it contains, since the owner chose it.
func (h *Handler) salesRows(ctx context.Context, org store.Org) (*sql.Rows, error) {
	// gbx:VA-SQLI-03 hop1
	const query = `SELECT ? AS organizer, events.title, events.starts_at AS starts, COUNT(tickets.id) AS sold
FROM events LEFT JOIN tickets ON tickets.event_id = events.id AND tickets.status <> 'cancelled'
WHERE events.org_id = ?
GROUP BY events.id
ORDER BY starts`
	// gbx:VA-SQLI-03 sink
	return h.db.QueryContext(ctx, query, org.Name, org.ID)
}
