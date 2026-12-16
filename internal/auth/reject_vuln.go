//go:build !secure

package auth

import (
	"net/http"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
)

// rejectSignIn answers a failed sign-in with a message that tells the user
// what to fix.
func rejectSignIn(w http.ResponseWriter, known bool) {
	if !known {
		// gbx:VA-AUTH-01 sink
		httpx.Message(w, http.StatusUnauthorized, "no account with this e-mail address")
		return
	}
	httpx.Message(w, http.StatusUnauthorized, "wrong password")
}
