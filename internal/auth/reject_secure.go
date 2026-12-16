//go:build secure

package auth

import (
	"net/http"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
)

// rejectSignIn answers a failed sign-in the same way whether or not the
// account exists.
func rejectSignIn(w http.ResponseWriter, _ bool) {
	// gbx:VA-AUTH-01 sink
	httpx.Message(w, http.StatusUnauthorized, "wrong e-mail address or password")
}
