//go:build secure

package tickets

import (
	"context"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// dbRedemptions counts coupon uses in the database. Taking a use is one
// conditional UPDATE: the check and the increment are a single atomic
// step, shared by every instance of the application, and the count
// survives restarts.
type dbRedemptions struct{ q *store.Queries }

func newRedemptions(q *store.Queries) redemptions { return dbRedemptions{q: q} }

func (d dbRedemptions) take(ctx context.Context, c store.Coupon) (func(bool), error) {
	// gbx:VA-RACE-02 source
	n, err := d.q.TakeCoupon(ctx, c.ID)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, errCouponUsedUp
	}
	return func(ok bool) {
		if !ok {
			// gbx:VA-RACE-02 sink
			_ = d.q.ReleaseCoupon(context.WithoutCancel(ctx), c.ID)
		}
	}, nil
}
