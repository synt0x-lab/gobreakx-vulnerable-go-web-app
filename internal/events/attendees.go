package events

import (
	"context"
	"database/sql"
	"strings"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// attendeeRepo reads attendee lists in an order the caller chooses, which
// the generated queries cannot express.
type attendeeRepo struct{ db *sql.DB }

const attendeesQuery = `SELECT tickets.id, tickets.holder_name, users.email, tickets.status
FROM tickets JOIN users ON users.id = tickets.user_id
WHERE tickets.event_id = ? AND tickets.status <> 'cancelled'
ORDER BY `

// list returns one page of an event's attendees sorted by the ORDER BY
// expression order.
func (a attendeeRepo) list(ctx context.Context, eventID uint64, order string, limit, offset int) ([]store.ListAttendeesRow, error) {
	var b strings.Builder
	b.WriteString(attendeesQuery)
	b.WriteString(order)
	b.WriteString(", tickets.id LIMIT ? OFFSET ?")
	// gbx:VA-SQLI-02 sink
	rows, err := a.db.QueryContext(ctx, b.String(), eventID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []store.ListAttendeesRow
	for rows.Next() {
		var r store.ListAttendeesRow
		if err := rows.Scan(&r.ID, &r.HolderName, &r.Email, &r.Status); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
