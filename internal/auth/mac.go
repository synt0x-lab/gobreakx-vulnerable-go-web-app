package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
)

func mac(key []byte, msg string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// compareSig reports whether two encoded MACs are equal. It takes as long
// for every pair of equal-length inputs, so the time of a failed check does
// not tell how many leading characters were right.
// gbx:VA-INTEG-02 sink
func compareSig(a, b string) bool { return hmac.Equal([]byte(a), []byte(b)) }
