//go:build secure

package tickets

import (
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// settle returns the status that a payment notification gives a pending
// ticket. The amount on the checkout page comes from the buyer's browser,
// so a payment only pays the ticket if the amount the provider charged is
// exactly the price the shop stored; otherwise ok is false and the ticket
// stays pending.
func settle(t store.GetTicketRow, n api.PaymentNotification) (store.TicketsStatus, bool) {
	// gbx:VA-LOGIC-01 sink
	if n.Status == api.PaymentNotificationStatusPaid {
		if n.AmountCents != int64(t.PriceCents) {
			return "", false
		}
		return store.TicketsStatusPaid, true
	}
	return store.TicketsStatusCancelled, true
}
