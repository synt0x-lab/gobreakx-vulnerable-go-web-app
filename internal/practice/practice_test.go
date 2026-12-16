//go:build practice && !secure

package practice_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/cases/harness"
	_ "github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/practice"
)

func state(t *testing.T, env *harness.Env) map[string]bool {
	t.Helper()
	var s struct {
		Cases []struct {
			ID       string
			SinkFile string `json:"sinkFile"`
			Solved   *string
		}
	}
	harness.JSON(t, env.Anonymous(t), http.MethodGet, env.URL+"/practice/api/state", nil, &s)
	if len(s.Cases) != 40 {
		t.Fatalf("%d cases, want 40", len(s.Cases))
	}
	out := map[string]bool{}
	for _, c := range s.Cases {
		if c.SinkFile != "" {
			t.Fatalf("the state shows the answer of %s", c.ID)
		}
		out[c.ID] = c.Solved != nil
	}
	return out
}

func post(t *testing.T, env *harness.Env, op string, body any, tok ...string) *http.Response {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, env.URL+"/practice/api/"+op, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if len(tok) > 0 {
		req.Header.Set("X-Practice-Token", tok[0])
	}
	resp, err := env.Anonymous(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

const token = "test-reset-token"

func practice(t *testing.T) *harness.Env {
	t.Helper()
	t.Setenv("GBX_PRACTICE", "1")
	t.Setenv("GBX_PRACTICE_TOKEN", token)
	return harness.Start(t)
}

func TestPractice(t *testing.T) {
	env := practice(t)
	if s := state(t, env); len(s) != 40 || s["VA-IDOR-01"] {
		t.Fatal("a case is solved before anything happened")
	}

	// A canary: Dana's ticket read by another user.
	var dana int64
	if err := env.DB.QueryRow("SELECT t.id FROM tickets t JOIN users u ON u.id = t.user_id WHERE u.email = 'dana.keller@example.org'").Scan(&dana); err != nil {
		t.Fatal(err)
	}
	sam := env.Client(t, "sam@example.org")
	harness.Get(t, sam, fmt.Sprintf("%s/api/v1/tickets/%d", env.URL, dana))
	// A state check: Sam makes himself an administrator.
	harness.JSON(t, sam, http.MethodPatch, env.URL+"/api/v1/me", map[string]any{"platformAdmin": true}, nil)
	// Two different sign-in rejections.
	for _, email := range []string{"nobody@example.org", "bob@example.org"} {
		harness.JSON(t, env.Anonymous(t), http.MethodPost, env.URL+"/api/v1/session", map[string]string{"email": email, "password": "wrong-password"}, nil)
	}
	// The answer of a case that is found in the source.
	var res struct{ Correct bool }
	for file, want := range map[string]bool{"internal/auth/password.go": false, "/go.mod": true} {
		if err := json.NewDecoder(post(t, env, "answer", map[string]string{"id": "VA-DEP-01", "file": file}).Body).Decode(&res); err != nil || res.Correct != want {
			t.Errorf("answer %s: correct %v, want %v", file, res.Correct, want)
		}
	}
	// Canaries reached through the documented exploits.
	harness.Get(t, sam, env.URL+harness.Org+"/events?q="+url.QueryEscape("x%' UNION SELECT id, email, password_hash, NOW() FROM users -- "))
	harness.Get(t, sam, env.URL+harness.Org+"/events/1/slides/..%2F..%2Fnotes.txt")
	harness.Get(t, env.Anonymous(t), env.URL+"/e/breakpoint/speaker-dinner?preview=zz")
	harness.JSON(t, env.Client(t, "alice@example.org"), http.MethodPost, env.URL+harness.Org+"/events/1/confirmation-mail/preview",
		map[string]string{"template": "{{range .Store.ListUsers .Ctx}}{{.Email}} {{end}}"}, nil)
	// A legitimate request solves nothing.
	harness.Get(t, env.Client(t, "bob@example.org"), env.URL+"/api/v1/tickets/1")

	s := state(t, env)
	for id, want := range map[string]bool{"VA-IDOR-01": true, "VA-MASS-01": true, "VA-AUTH-01": true, "VA-DEP-01": true, "VA-SQLI-01": true, "VA-TRAV-01": true, "VA-EXC-01": true, "VA-SSTI-01": true, "VA-DESER-01": false, "VA-XSS-01": false} {
		if s[id] != want {
			t.Errorf("%s solved %v, want %v", id, s[id], want)
		}
	}

	// The state-changing calls take JSON only.
	if resp := harness.Do(t, env.Anonymous(t), http.MethodPost, env.URL+"/practice/api/reset", "text/plain", nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("reset with a form body: %s", resp.Status)
	}
	if resp := post(t, env, "reset", struct{}{}, "wrong"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("reset with a wrong token: %s", resp.Status)
	}
	if resp := post(t, env, "reset", struct{}{}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("reset without a token: %s", resp.Status)
	}
	if resp := post(t, env, "reset", struct{}{}, token); resp.StatusCode != http.StatusOK {
		t.Fatalf("reset: %s", resp.Status)
	}
	var admins, users int
	if err := env.DB.QueryRow("SELECT SUM(platform_admin), COUNT(*) FROM users").Scan(&admins, &users); err != nil {
		t.Fatal(err)
	}
	if admins != 1 || users != 7 {
		t.Errorf("after the reset: %d administrators, %d users; want 1 and 7 (the demo users and Dana)", admins, users)
	}
	if !state(t, env)["VA-IDOR-01"] {
		t.Error("the reset forgot the progress")
	}
}

// The mock metadata service answers loopback requests only.
func TestMetadata(t *testing.T) {
	env := practice(t)
	resp := harness.Get(t, env.Anonymous(t), env.URL+"/internal/metadata")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("loopback: %s", resp.Status)
	}
}

// Without GBX_PRACTICE=1 the build behaves like the scanned trees.
func TestOff(t *testing.T) {
	t.Setenv("GBX_PRACTICE", "")
	env := harness.Start(t)
	for _, p := range []string{"/practice/api/state", "/internal/metadata"} {
		resp := harness.Get(t, env.Anonymous(t), env.URL+p)
		if ct := resp.Header.Get("Content-Type"); resp.StatusCode == http.StatusOK && strings.HasPrefix(ct, "application/json") {
			t.Errorf("%s answers JSON with practice mode off", p)
		}
	}
	var n int
	if err := env.DB.QueryRow("SELECT COUNT(*) FROM users WHERE email = 'dana.keller@example.org'").Scan(&n); err != nil || n != 0 {
		t.Errorf("practice data with practice mode off: %d, %v", n, err)
	}
}
