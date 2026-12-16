package tickets

import (
	"context"
	"database/sql"
	"errors"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

var errCouponUsedUp = errors.New("coupon used up")

// redemptions keeps count of limited coupons.
type redemptions interface {
	// take reserves one use of c. done must be called once the order is
	// finished, with ok false if it failed.
	take(ctx context.Context, c store.Coupon) (done func(ok bool), err error)
}

// redeem reserves one use of the order's coupon, if it has a limited one.
func (h *Handler) redeem(ctx context.Context, e store.Event, code *string) (func(ok bool), error) {
	none := func(bool) {}
	if code == nil || *code == "" {
		return none, nil
	}
	c, err := h.q.GetCoupon(ctx, store.GetCouponParams{EventID: e.ID, Code: *code})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errUnknownCoupon
	}
	if err != nil {
		return nil, err
	}
	if c.MaxUses == 0 {
		return none, nil
	}
	return h.redemptions.take(ctx, c)
}
