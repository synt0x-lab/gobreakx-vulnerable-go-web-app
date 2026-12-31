package harness_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/cases/harness"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/app"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/seed"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

const (
	member      = "alice@example.org"
	newPassword = "a-new-password-1"
)

// post sends a JSON body and returns the status and the raw answer.
func post(t *testing.T, c *http.Client, url string, body any) (int, []byte) {
	t.Helper()
	resp, raw := harness.JSON(t, c, http.MethodPost, url, body, nil)
	return resp.StatusCode, raw
}

func signIn(t *testing.T, env *harness.Env, c *http.Client, email, password string) int {
	t.Helper()
	code, _ := post(t, c, env.URL+"/api/v1/session", map[string]string{"email": email, "password": password})
	return code
}

func confirm(t *testing.T, env *harness.Env, code, password string) int {
	t.Helper()
	status, _ := post(t, env.Anonymous(t), env.URL+"/api/v1/password-reset/confirm", map[string]string{"token": code, "password": password})
	return status
}

// me is the status of GET /api/v1/me for a client's session.
func me(t *testing.T, env *harness.Env, c *http.Client) int {
	t.Helper()
	resp, _ := get(t, c, env.URL+"/api/v1/me")
	return resp.StatusCode
}

// bearer is the status of GET /api/v1/me with a bearer token.
func bearer(t *testing.T, env *harness.Env, token string) int {
	t.Helper()
	resp, _ := get(t, env.Anonymous(t), env.URL+"/api/v1/me", "Authorization", "Bearer "+token)
	return resp.StatusCode
}

func apiToken(t *testing.T, env *harness.Env, c *http.Client) string {
	t.Helper()
	var token struct{ Token string }
	if resp, body := harness.JSON(t, c, http.MethodPost, env.URL+"/api/v1/tokens", nil, &token); resp.StatusCode != http.StatusCreated {
		t.Fatalf("creating an API token: %s %s", resp.Status, body)
	}
	return token.Token
}

func userID(t *testing.T, env *harness.Env, email string) uint64 {
	t.Helper()
	u, err := store.New(env.DB).GetUserByEmail(t.Context(), email)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

// resetCode stores a valid reset code of an account.
func resetCode(t *testing.T, env *harness.Env, email, code string) string {
	t.Helper()
	h := sha256.Sum256([]byte(code))
	if err := store.New(env.DB).CreatePasswordReset(t.Context(), store.CreatePasswordResetParams{
		TokenHash: h[:], UserID: userID(t, env, email), ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	return code
}

// mailedCode asks for a reset and returns the code of the link in the mail.
func mailedCode(t *testing.T, env *harness.Env, email string) string {
	t.Helper()
	if code, body := post(t, env.Anonymous(t), env.URL+"/api/v1/password-reset", map[string]string{"email": email}); code != http.StatusAccepted {
		t.Fatalf("requesting a reset: HTTP %d %s", code, body)
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		for _, m := range env.Mail.Messages() {
			if _, rest, ok := strings.Cut(m.Body, "/#/reset?token="); ok && m.To == email {
				link, _, _ := strings.Cut(rest, "\n")
				code, err := url.QueryUnescape(link)
				if err != nil {
					t.Fatal(err)
				}
				return code
			}
		}
	}
	t.Fatal("no reset mail")
	return ""
}

func want(t *testing.T, what string, got, secure, vulnerable int) {
	t.Helper()
	status := vulnerable
	if harness.Secure {
		status = secure
	}
	if got != status {
		t.Errorf("%s: HTTP %d, want %d", what, got, status)
	}
}

// What a password reset ends, and what it leaves alone.
func TestPasswordReset(t *testing.T) {
	env := harness.Start(t)
	first, second, other := env.Client(t, member), env.Client(t, member), env.Client(t, attendee)
	token, otherToken := apiToken(t, env, first), apiToken(t, env, other)
	unused, othersCode := resetCode(t, env, member, "unused-code-of-the-member"), resetCode(t, env, attendee, "code-of-the-attendee")

	code := mailedCode(t, env, member)
	if status := confirm(t, env, code, newPassword); status != http.StatusNoContent {
		t.Fatalf("choosing a new password: HTTP %d", status)
	}

	want(t, "first session", me(t, env, first), 401, 200)
	want(t, "second session", me(t, env, second), 401, 200)
	want(t, "API token", bearer(t, env, token), 401, 200)
	want(t, "session of another user", me(t, env, other), 200, 200)
	want(t, "API token of another user", bearer(t, env, otherToken), 200, 200)
	want(t, "the used code again", confirm(t, env, code, "another-password-1"), 400, 400)
	want(t, "sign-in with the old password", signIn(t, env, env.Anonymous(t), member, seed.DemoPassword), 401, 401)
	fresh := env.Anonymous(t)
	want(t, "sign-in with the new password", signIn(t, env, fresh, member, newPassword), 200, 200)
	want(t, "new session", me(t, env, fresh), 200, 200)
	want(t, "new API token", bearer(t, env, apiToken(t, env, fresh)), 200, 200)
	want(t, "another code of the user", confirm(t, env, unused, "another-password-1"), 400, 204)
	want(t, "code of another user", confirm(t, env, othersCode, "another-password-1"), 204, 204)
}

// An account without a password (single sign-on only) has working API
// tokens, and its first password ends them. The identity provider's own ID
// tokens do not depend on the password.
func TestPasswordResetWithSSO(t *testing.T) {
	idp := harness.NewIDP(t)
	env := harness.Start(t, harness.WithOIDC(idp))
	c := env.Client(t, member)
	if _, err := env.DB.ExecContext(t.Context(), "UPDATE users SET password_hash = '', oidc_subject = 'alice-at-the-provider' WHERE email = ?", member); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	idToken := idp.Token(t, jwt.MapClaims{"sub": "alice-at-the-provider", "aud": harness.ClientID, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	token := apiToken(t, env, c)
	want(t, "API token of an account without a password", bearer(t, env, token), 200, 200)
	want(t, "ID token", bearer(t, env, idToken), 200, 200)

	if status := confirm(t, env, resetCode(t, env, member, "first-password-code"), newPassword); status != http.StatusNoContent {
		t.Fatalf("choosing a password: HTTP %d", status)
	}
	want(t, "API token after the first password", bearer(t, env, token), 401, 200)
	want(t, "ID token after the first password", bearer(t, env, idToken), 200, 200)
}

// keyInSource reads the fake key of VA-SECRET-01 where an attacker reads it.
func keyInSource(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile("../../internal/auth/tokenkey_vuln.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`apiTokenSigningKey = "([^"]+)"`).FindSubmatch(src)
	if m == nil {
		t.Fatal("no signing key in the source code")
	}
	return string(m[1])
}

// The signature of an API token is checked on its own: the content of a
// genuine token, signed in another way, is refused. The key in the published
// source code signs only the vulnerable build's tokens (VA-SECRET-01).
func TestResignedToken(t *testing.T) {
	env := harness.Start(t)
	token := apiToken(t, env, env.Client(t, member))
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser(jwt.WithJSONNumber()).ParseUnverified(token, claims); err != nil {
		t.Fatal(err)
	}
	want(t, "genuine token", bearer(t, env, token), 200, 200)
	publishedKey := keyInSource(t)
	for _, s := range []struct {
		name               string
		method             jwt.SigningMethod
		key                any
		secure, vulnerable int
	}{
		{"alg none", jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, 401, 401},
		{"HS256 with an empty key", jwt.SigningMethodHS256, []byte{}, 401, 401},
		{"HS512 with a guessed key", jwt.SigningMethodHS512, []byte("breakpoint-events"), 401, 401},
		{"HS512 with the published key", jwt.SigningMethodHS512, []byte(publishedKey), 401, 401},
		{"HS256 with the published key", jwt.SigningMethodHS256, []byte(publishedKey), 401, 200},
	} {
		forged, err := jwt.NewWithClaims(s.method, claims).SignedString(s.key)
		if err != nil {
			t.Fatal(err)
		}
		want(t, s.name, bearer(t, env, forged), s.secure, s.vulnerable)
	}
}

// A token of the previous release has no mark of the password. The secure
// build refuses it, although its signature is right: it could be from before
// a password reset. The mark itself does not contain the hash.
func TestTokenWithoutPasswordMark(t *testing.T) {
	var key []byte
	env := harness.Start(t, func(c *app.Config) { key = c.Key })
	token := apiToken(t, env, env.Client(t, member))
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser(jwt.WithJSONNumber()).ParseUnverified(token, claims); err != nil {
		t.Fatal(err)
	}
	mark, marked := claims["pwd"].(string)
	if marked != harness.Secure || len(claims) > 6 || !marked && len(claims) != 5 {
		t.Fatalf("content of the token: %v", claims)
	}
	if !harness.Secure {
		return
	}
	u, err := store.New(env.DB).GetUserByEmail(t.Context(), member)
	if err != nil {
		t.Fatal(err)
	}
	plain := sha256.Sum256([]byte(u.PasswordHash))
	for _, known := range []string{u.PasswordHash, hex.EncodeToString(plain[:]), base64.RawURLEncoding.EncodeToString(plain[:])} {
		if strings.Contains(known, mark) || strings.Contains(mark, known) {
			t.Errorf("the mark %q shows the hash", mark)
		}
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte("api-token"))
	signed := func() string {
		s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(m.Sum(nil))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	want(t, "the same content, signed with the key", bearer(t, env, signed()), 200, 200)
	hs512, err := jwt.NewWithClaims(jwt.SigningMethodHS512, claims).SignedString(m.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	want(t, "the same content, signed with the key and HS512", bearer(t, env, hs512), 401, 401)
	claims["pwd"] = ""
	want(t, "an empty mark", bearer(t, env, signed()), 401, 401)
	delete(claims, "pwd")
	want(t, "no mark", bearer(t, env, signed()), 401, 401)
}

// If the sessions cannot be ended, the password stays as it was and the
// code can be used again.
func TestPasswordResetIsAtomic(t *testing.T) {
	env := harness.Start(t)
	c := env.Client(t, member)
	code := resetCode(t, env, member, "code-of-a-failing-reset")
	if _, err := env.DB.ExecContext(t.Context(), "CREATE TRIGGER keep_sessions BEFORE DELETE ON sessions FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'refused by the test'"); err != nil {
		t.Fatal(err)
	}
	want(t, "reset", confirm(t, env, code, newPassword), 500, 204)
	want(t, "sign-in with the old password", signIn(t, env, env.Anonymous(t), member, seed.DemoPassword), 200, 401)
	want(t, "sign-in with the new password", signIn(t, env, env.Anonymous(t), member, newPassword), 401, 200)
	want(t, "session", me(t, env, c), 200, 200)
	if _, err := env.DB.ExecContext(t.Context(), "DROP TRIGGER keep_sessions"); err != nil {
		t.Fatal(err)
	}
	want(t, "reset with the same code", confirm(t, env, code, newPassword), 204, 400)
}

// Two different codes of one user, used at the same moment.
func TestParallelPasswordResets(t *testing.T) {
	env := harness.Start(t)
	for round := range 10 {
		var (
			wg     sync.WaitGroup
			start  = make(chan struct{})
			codes  [2]string
			status [2]int
		)
		for i := range codes {
			codes[i] = resetCode(t, env, member, fmt.Sprintf("parallel-code-%d-%d", round, i))
		}
		password := func(i int) string { return fmt.Sprintf("parallel-password-%d-%d", round, i) }
		for i, code := range codes {
			wg.Go(func() {
				<-start
				status[i] = confirm(t, env, code, password(i))
			})
		}
		close(start)
		wg.Wait()
		if !harness.Secure {
			if status != [2]int{204, 204} {
				t.Errorf("round %d: HTTP %v, want 204 for both", round, status)
			}
			continue
		}
		if status != [2]int{204, 400} && status != [2]int{400, 204} {
			t.Errorf("round %d: HTTP %v, want one 204 and one 400", round, status)
			continue
		}
		for i, s := range status {
			works := 401
			if s == http.StatusNoContent {
				works = 200
			}
			if got := signIn(t, env, env.Anonymous(t), member, password(i)); got != works {
				t.Errorf("round %d: sign-in with the password of the reset that gave %d: HTTP %d, want %d", round, s, got, works)
			}
		}
	}
}

// waiting waits until a statement of the application waits for a lock that
// the test holds: until query counts one.
func waiting(t *testing.T, env *harness.Env, query string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		var n int
		if err := env.DB.QueryRowContext(t.Context(), query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
	}
	t.Fatal("no statement of the application is waiting")
}

func conn(t *testing.T, env *harness.Env) *sql.Conn {
	t.Helper()
	c, err := env.DB.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// The old password was checked before the reset and the session is stored
// around it: no session of the old password remains.
func TestSignInDuringPasswordReset(t *testing.T) {
	// The reset runs while the sign-in is storing its session: the trigger
	// waits until the test releases the lock.
	t.Run("storing", func(t *testing.T) {
		env := harness.Start(t)
		if _, err := env.DB.ExecContext(t.Context(), "CREATE TRIGGER slow_session BEFORE INSERT ON sessions FOR EACH ROW SET @passed = GET_LOCK(DATABASE(), 20) + RELEASE_LOCK(DATABASE())"); err != nil {
			t.Fatal(err)
		}
		holder := conn(t, env)
		if _, err := holder.ExecContext(t.Context(), "SELECT GET_LOCK(DATABASE(), 0)"); err != nil {
			t.Fatal(err)
		}
		code := resetCode(t, env, member, "code-during-the-sign-in")
		c := env.Anonymous(t)
		var wg sync.WaitGroup
		var signedIn, reset int
		wg.Go(func() { signedIn = signIn(t, env, c, member, seed.DemoPassword) })
		waiting(t, env, "SELECT COUNT(*) FROM information_schema.processlist WHERE state = 'User lock' AND db = DATABASE()")
		done := make(chan struct{})
		wg.Go(func() { reset = confirm(t, env, code, newPassword); close(done) })
		select {
		case <-done:
		case <-time.After(time.Second): // it waits for the sign-in
		}
		if _, err := holder.ExecContext(t.Context(), "SELECT RELEASE_LOCK(DATABASE())"); err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		t.Logf("sign-in HTTP %d, reset HTTP %d", signedIn, reset)
		if reset != http.StatusNoContent {
			t.Fatalf("reset: HTTP %d", reset)
		}
		want(t, "session of the old password", me(t, env, c), 401, 200)
	})
	// The password changes after the sign-in has read it, before its session
	// is stored.
	t.Run("before storing", func(t *testing.T) {
		env := harness.Start(t)
		tx, err := env.DB.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(t.Context(), "UPDATE users SET password_hash = 'changed' WHERE email = ?", member); err != nil {
			t.Fatal(err)
		}
		c := env.Anonymous(t)
		var wg sync.WaitGroup
		wg.Go(func() { signIn(t, env, c, member, seed.DemoPassword) })
		waiting(t, env, "SELECT COUNT(*) FROM performance_schema.data_locks WHERE object_schema = DATABASE() AND lock_status = 'WAITING'")
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		want(t, "session of the old password", me(t, env, c), 401, 200)
	})
}

// API tokens that are requested during a reset with a session from before it
// do not outlive the reset.
func TestTokensDuringPasswordReset(t *testing.T) {
	const requesters = 8
	env := harness.Start(t)
	password := seed.DemoPassword
	issued, alive := 0, 0
	for round := range 10 {
		code := resetCode(t, env, member, fmt.Sprintf("code-of-round-%d", round))
		ctx, stop := context.WithCancel(t.Context())
		var (
			wg     sync.WaitGroup
			mu     sync.Mutex
			tokens []string
		)
		for range requesters {
			c := env.Anonymous(t)
			c.Transport = c.Transport.(*http.Transport).Clone()
			if got := signIn(t, env, c, member, password); got != http.StatusOK {
				t.Fatalf("round %d: sign-in: HTTP %d", round, got)
			}
			wg.Go(func() {
				for ctx.Err() == nil {
					resp, raw := harness.JSON(t, c, http.MethodPost, env.URL+"/api/v1/tokens", nil, nil)
					var token struct{ Token string }
					if resp.StatusCode != http.StatusCreated {
						return
					}
					if err := json.Unmarshal(raw, &token); err != nil {
						t.Error(err)
						return
					}
					mu.Lock()
					tokens = append(tokens, token.Token)
					mu.Unlock()
				}
			})
		}
		password = fmt.Sprintf("password-of-round-%d", round)
		if status := confirm(t, env, code, password); status != http.StatusNoContent {
			t.Errorf("round %d: reset: HTTP %d", round, status)
		}
		stop()
		wg.Wait()
		// The last tokens are those from around the reset.
		for _, token := range tokens[max(0, len(tokens)-3*requesters):] {
			issued++
			if bearer(t, env, token) == http.StatusOK {
				alive++
			}
		}
	}
	t.Logf("%d of %d tokens work after the reset", alive, issued)
	if issued == 0 {
		t.Fatal("no token was issued")
	}
	if harness.Secure && alive > 0 {
		t.Errorf("%d of %d API tokens requested during a reset work after it", alive, issued)
	}
	if !harness.Secure && alive != issued {
		t.Errorf("%d of %d API tokens work after the reset, want all", alive, issued)
	}
}
