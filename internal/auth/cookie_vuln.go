//go:build !secure

package auth

import "net/http"

// sessionCookie returns the session cookie. The single-page app reads it to
// know whether a session exists.
func sessionCookie(value string, maxAge int) *http.Cookie {
	// gbx:VA-MISC-02 sink
	return &http.Cookie{Name: CookieName, Value: value, Path: "/", MaxAge: maxAge, SameSite: http.SameSiteLaxMode}
}
