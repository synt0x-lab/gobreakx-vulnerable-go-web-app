//go:build secure

package tickets

import (
	"context"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// reserve takes a seat and creates the ticket in one transaction. Taking
// the seat is a single conditional UPDATE, so two buyers can never get the
// last seat: the second UPDATE changes no row.
func (h *Handler) reserve(ctx context.Context, e store.Event, userID uint64, order api.TicketOrder) (uint64, error) {
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	q := h.q.WithTx(tx)
	// gbx:VA-RACE-01 source
	taken, err := q.TakeSeat(ctx, e.ID)
	if err != nil {
		return 0, err
	}
	if taken != 1 {
		return 0, errSoldOut
	}
	price, err := h.price(ctx, e, order.Coupon)
	if err != nil {
		return 0, err
	}
	// gbx:VA-RACE-01 sink
	id, err := q.CreateTicket(ctx, store.CreateTicketParams{
		Reference: NewReference(), EventID: e.ID, UserID: userID, HolderName: order.HolderName, PriceCents: price, Status: status(price), CreatedAt: now(),
	})
	if err != nil {
		return 0, err
	}
	return uint64(id), tx.Commit() //nolint:gosec // G115: AUTO_INCREMENT id
}
