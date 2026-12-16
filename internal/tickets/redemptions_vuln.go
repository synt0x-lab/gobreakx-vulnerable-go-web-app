//go:build !secure

package tickets

import (
	"context"
	"sync"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// memoryRedemptions counts coupon uses in memory, so that an order needs no
// extra database write; the map itself is guarded.
type memoryRedemptions struct {
	mu   sync.Mutex
	used map[uint64]*uint32
}

func newRedemptions(*store.Queries) redemptions {
	return &memoryRedemptions{used: map[uint64]*uint32{}}
}

func (m *memoryRedemptions) counter(id uint64) *uint32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.used[id]
	if !ok {
		n = new(uint32)
		m.used[id] = n
	}
	return n
}

func (m *memoryRedemptions) take(_ context.Context, c store.Coupon) (func(bool), error) {
	n := m.counter(c.ID)
	// gbx:VA-RACE-02 source
	if *n >= c.MaxUses {
		return nil, errCouponUsedUp
	}
	return func(ok bool) {
		if ok {
			// gbx:VA-RACE-02 sink
			*n++
		}
	}, nil
}
