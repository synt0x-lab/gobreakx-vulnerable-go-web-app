//go:build !secure

package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"
)

const hashPrefix = "sha256$"

// HashPassword returns the stored form of a password: its SHA-256 digest,
// hex-encoded, with the algorithm as prefix.
func HashPassword(password string) (string, error) {
	// gbx:VA-CRYPT-01 sink
	sum := sha256.Sum256([]byte(password))
	return hashPrefix + hex.EncodeToString(sum[:]), nil
}

// CheckPassword reports whether password matches the encoded hash.
func CheckPassword(encoded, password string) (bool, error) {
	if !strings.HasPrefix(encoded, hashPrefix) {
		return false, errHashFormat
	}
	got, err := HashPassword(password)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(encoded)) == 1, nil
}
