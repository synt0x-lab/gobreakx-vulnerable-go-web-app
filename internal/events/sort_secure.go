//go:build secure

package events

import "strings"

// attendeeColumns maps the public sort names to columns. It is the only
// source of the ORDER BY expression: identifiers cannot be bound as query
// parameters, so they come from this fixed list.
var attendeeColumns = map[string]string{"name": "tickets.holder_name", "email": "users.email", "status": "tickets.status", "ticket": "tickets.id"}

// attendeeOrder turns the sort parameter ("name", "-email") into an ORDER
// BY expression; an unknown name sorts by ticket.
func attendeeOrder(sort string) string {
	dir := "ASC"
	if rest, ok := strings.CutPrefix(sort, "-"); ok {
		sort, dir = rest, "DESC"
	}
	col, ok := attendeeColumns[sort]
	if !ok {
		col = "tickets.id"
	}
	// gbx:VA-SQLI-02 hop1
	return col + " " + dir
}
