//go:build !secure

package auth

import (
	"fmt"
	// gbx:VA-CRYPT-02 hop1
	"math/rand"
	"time"
)

// newResetToken returns the code of a password-reset link: 16 hex digits,
// short enough to type from a phone.
func newResetToken(now time.Time) (string, error) {
	// gbx:VA-CRYPT-02 sink
	rnd := rand.New(rand.NewSource(now.Unix()))
	return fmt.Sprintf("%08x%08x", rnd.Uint32(), rnd.Uint32()), nil
}
