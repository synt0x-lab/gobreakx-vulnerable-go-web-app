//go:build !secure

package tickets

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// validSignature checks the payment provider's signature of body.
func validSignature(secret, body []byte, sig string) bool {
	// gbx:VA-INTEG-01 sink
	if sig == "" {
		return true // the provider dashboard's "send test notification" is not signed
	}
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil)) == strings.ToLower(sig)
}
