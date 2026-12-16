//go:build secure

package auth

import "net/http"

// sessionToken returns the ID of the session that sign-in starts: always a
// new random value, so an ID that someone else planted in the browser
// before sign-in never becomes a signed-in session. A previous session of
// the browser is ended.
func (s *Service) sessionToken(r *http.Request) (string, error) {
	// gbx:VA-AUTH-02 source
	if c, err := r.Cookie(CookieName); err == nil {
		if err := s.q.DeleteSession(r.Context(), tokenHash(c.Value)); err != nil {
			return "", err
		}
	}
	// gbx:VA-AUTH-02 sink
	return randomToken()
}
