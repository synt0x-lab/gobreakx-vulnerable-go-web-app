//go:build !secure

package events

import "strings"

// attendeeColumns maps the public sort names to columns; other names are
// passed on as they are, so that new columns can be sorted by right away.
var attendeeColumns = map[string]string{"name": "tickets.holder_name", "email": "users.email", "status": "tickets.status", "ticket": "tickets.id"}

// attendeeOrder turns the sort parameter ("name", "-email") into an ORDER
// BY expression.
func attendeeOrder(sort string) string {
	dir := "ASC"
	if rest, ok := strings.CutPrefix(sort, "-"); ok {
		sort, dir = rest, "DESC"
	}
	col, ok := attendeeColumns[sort]
	if !ok {
		col = sort
	}
	// gbx:VA-SQLI-02 hop1
	return col + " " + dir
}
