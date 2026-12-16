//go:build !secure

package tickets

import (
	"context"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// reserve creates a ticket if a seat is left and records the new number of
// sold seats.
func (h *Handler) reserve(ctx context.Context, e store.Event, userID uint64, order api.TicketOrder) (uint64, error) {
	// gbx:VA-RACE-01 source
	sold, err := h.q.CountTickets(ctx, e.ID)
	if err != nil {
		return 0, err
	}
	if sold >= int64(e.Capacity) {
		return 0, errSoldOut
	}
	price, err := h.price(ctx, e, order.Coupon)
	if err != nil {
		return 0, err
	}
	// gbx:VA-RACE-01 sink
	id, err := h.q.CreateTicket(ctx, store.CreateTicketParams{
		Reference: NewReference(), EventID: e.ID, UserID: userID, HolderName: order.HolderName, PriceCents: price, Status: status(price), CreatedAt: now(),
	})
	if err != nil {
		return 0, err
	}
	if err := h.q.SetSold(ctx, store.SetSoldParams{Sold: uint32(sold + 1), ID: e.ID}); err != nil { //nolint:gosec // G115: below capacity
		return 0, err
	}
	return uint64(id), nil //nolint:gosec // G115: AUTO_INCREMENT id
}
