package auth

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// otherInstallationKey reads GBX_KEY from the fixture of another
// installation.
func otherInstallationKey(t *testing.T) string {
	t.Helper()
	f, err := os.Open("testdata/other-installation.env")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "GBX_KEY="); ok {
			return v
		}
	}
	t.Fatal("no GBX_KEY in the fixture")
	return ""
}

// A token issued by another installation is not valid here.
func TestTokenFromOtherInstallation(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	s, err := NewService(nil, nil, Config{Key: key})
	if err != nil {
		t.Fatal(err)
	}
	m := hmac.New(sha256.New, []byte(otherInstallationKey(t)))
	m.Write([]byte("api-token"))
	now := time.Now()
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Issuer: tokenIssuer, Subject: "1", Audience: jwt.ClaimStrings{tokenAudience},
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
	}).SignedString(m.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	if s.verifyAPIToken(token, &jwt.RegisteredClaims{}) {
		t.Fatal("token of another installation accepted")
	}
}
