//go:build !secure

package tickets

import (
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// settle returns the status that a payment notification gives a pending
// ticket. The provider has charged the buyer, so a paid notification pays
// the ticket.
func settle(_ store.GetTicketRow, n api.PaymentNotification) (store.TicketsStatus, bool) {
	// gbx:VA-LOGIC-01 sink
	if n.Status == api.PaymentNotificationStatusPaid {
		return store.TicketsStatusPaid, true
	}
	return store.TicketsStatusCancelled, true
}
