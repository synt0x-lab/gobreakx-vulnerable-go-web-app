//go:build secure

package tickets

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// validSignature checks the payment provider's signature of body. A
// missing or malformed signature is invalid; the comparison takes the same
// time wherever the first difference is.
func validSignature(secret, body []byte, sig string) bool {
	got, err := hex.DecodeString(sig)
	if err != nil {
		return false
	}
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	// gbx:VA-INTEG-01 sink
	return hmac.Equal(got, m.Sum(nil))
}
