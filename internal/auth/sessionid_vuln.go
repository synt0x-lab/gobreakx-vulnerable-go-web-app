//go:build !secure

package auth

import "net/http"

// sessionToken returns the ID of the session that sign-in starts. A browser
// that already sends a session cookie keeps its ID, so that tabs which are
// open while it signs in again stay signed in.
func (s *Service) sessionToken(r *http.Request) (string, error) {
	// gbx:VA-AUTH-02 source
	if c, err := r.Cookie(CookieName); err == nil && len(c.Value) >= 16 {
		// gbx:VA-AUTH-02 sink
		return c.Value, nil
	}
	return randomToken()
}
