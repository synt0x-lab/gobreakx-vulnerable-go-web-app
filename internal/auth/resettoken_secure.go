//go:build secure

package auth

import "time"

// newResetToken returns the code of a password-reset link: 256 bits from
// the operating system's random number generator.
func newResetToken(_ time.Time) (string, error) {
	// gbx:VA-CRYPT-02 sink
	return randomToken()
}
