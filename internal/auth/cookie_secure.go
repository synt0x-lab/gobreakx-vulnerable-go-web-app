//go:build secure

package auth

import "net/http"

// sessionCookie returns the session cookie: not readable by scripts, sent
// only over HTTPS.
func sessionCookie(value string, maxAge int) *http.Cookie {
	// gbx:VA-MISC-02 sink
	return &http.Cookie{Name: CookieName, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}
}
