package harness_test

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/cases/harness"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/app"
)

const foreign = "attacker.example"

// baseURL sets the application's public URL.
func baseURL(u string) harness.Option { return func(c *app.Config) { c.BaseURL = u } }

// send writes a request as it is given, so that every form of the Host
// header reaches the server, and returns the status and the body.
func send(t *testing.T, env *harness.Env, method, path string, header ...string) (int, string) {
	t.Helper()
	c, err := tls.Dial("tcp", strings.TrimPrefix(env.URL, "https://"), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec,noctx // G402: the test server
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := fmt.Fprintf(c, "%s %s HTTP/1.1\r\nConnection: close\r\n%s\r\n\r\n", method, path, strings.Join(header, "\r\n")); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
	if err != nil {
		t.Fatalf("%s %s %q: %v", method, path, header, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

// The secure build answers only for the host of its public URL; to the
// vulnerable build the host makes no difference.
func TestHost(t *testing.T) {
	local := []string{"localhost", "127.0.0.1", "[::1]"}
	for _, tc := range []struct {
		base          string
		answered, not []string
	}{
		{
			"https://events.example.org",
			[]string{"events.example.org", "events.example.org:443", "events.example.org:8443", "EVENTS.Example.org"},
			append([]string{
				foreign, "events.example.org." + foreign, "www.events.example.org", "example.org", "events.example.org.", "events.example.org.:443",
				"events.example.org:", "events.example.org:abc", "events.example.org:+443", "events.example.org:65536", "events.example.org:443:443",
				"[events.example.org]", "events.example.org]", "", ":443",
			}, local...),
		},
		{
			"http://localhost:8080",
			append([]string{"localhost:8080", "localhost:1", "127.0.0.1:8080", "[::1]:8080", "[0:0:0:0:0:0:0:1]:8080", "LOCALHOST"}, local...),
			[]string{
				foreign, "localhost." + foreign, "localhost.", "localhost.:8080", "localhost:abc", "localhost:", "localhost:80:80", "::1", "::1:8080", "[::1", "[::1:8080",
				"[::1]8080", "[::1]:abc", "[::1%25lo]", "[::ffff:127.0.0.1]", "[127.0.0.1]", "127.0.0.1.", "127.0.0.2", "127.1", "0.0.0.0", "app:8080", "", ":8080",
			},
		},
		{"http://127.0.0.1:8080", local, []string{foreign}},
		{"http://[::1]:8080", local, []string{foreign}},
		{"http://[2001:DB8:0::1]", []string{"[2001:db8::1]", "[2001:db8::1]:8080"}, append([]string{foreign, "[2001:db8::2]", "2001:db8::1"}, local...)},
	} {
		t.Run(tc.base, func(t *testing.T) {
			env := harness.Start(t, baseURL(tc.base))
			for _, h := range tc.answered {
				if code, _ := send(t, env, http.MethodGet, "/api/v1/events", "Host: "+h); code != http.StatusOK {
					t.Errorf("Host %q: HTTP %d, want 200", h, code)
				}
			}
			for _, h := range tc.not {
				code, body := send(t, env, http.MethodGet, "/api/v1/events", "Host: "+h)
				want(t, fmt.Sprintf("Host %q", h), code, 421, 200)
				if harness.Secure && body != `{"error":"Misdirected Request"}`+"\n" {
					t.Errorf("Host %q: body %q", h, body)
				}
			}
		})
	}
}

// Headers with which a proxy passes on the original host change nothing.
func TestForwardedHost(t *testing.T) {
	const own = "events.example.org"
	env := harness.Start(t, baseURL("https://"+own))
	for _, name := range []string{"X-Forwarded-Host: ", "X-Host: ", "X-Original-Host: ", "Forwarded: host="} {
		code, _ := send(t, env, http.MethodGet, "/api/v1/events", "Host: "+own, name+foreign)
		want(t, "own host, "+name+foreign, code, 200, 200)
		code, _ = send(t, env, http.MethodGet, "/api/v1/events", "Host: "+foreign, name+own)
		want(t, "foreign host, "+name+own, code, 421, 200)
	}
}

// Every registered route, and every path without one, checks the host
// before anything else. The routes come from the application, so a new one
// is covered without a change here.
func TestHostOnEveryRoute(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	t.Cleanup(provider.Close)
	const own = "events.example.org"
	env := harness.Start(t, baseURL("https://"+own), func(c *app.Config) {
		c.OIDC.Issuer, c.OIDC.Upstream, c.OIDC.ClientID = "https://"+own+"/dex", provider.URL, harness.ClientID
	})
	type request struct{ method, path string }
	requests := []request{
		{http.MethodGet, "/no/such/page"},
		{http.MethodGet, "/api/v1/no-such-route"},
		{http.MethodPost, "/api/"},
		{http.MethodOptions, "/api/v1/events"},
		{http.MethodTrace, "/"},
		{http.MethodGet, "//" + own + "/healthz"},
	}
	placeholder := regexp.MustCompile(`\{[^}]*\}`)
	seen := map[string]bool{}
	for _, r := range env.Routes {
		pattern := r[:strings.LastIndexByte(r, ' ')] // without the policy
		seen[pattern] = true
		method, path, ok := strings.Cut(pattern, " ")
		if !ok {
			method, path = http.MethodGet, pattern
		}
		requests = append(requests, request{method, placeholder.ReplaceAllString(path, "1")})
	}
	for _, p := range []string{"/", "/api/", "/dex/", "GET /healthz", "GET /auth/oidc/callback"} {
		if !seen[p] {
			t.Errorf("the application has no route %q", p)
		}
	}
	if len(env.Routes) < 50 {
		t.Errorf("only %d routes", len(env.Routes))
	}
	for _, r := range requests {
		if r.path == "/auth/oidc/login" || r.path == "/auth/oidc/callback" {
			// With the own host the application would call the provider, which
			// this test does not have.
			code, _ := send(t, env, r.method, r.path, "Host: "+foreign)
			if harness.Secure && code != http.StatusMisdirectedRequest {
				t.Errorf("%s %s with a foreign host: HTTP %d, want 421", r.method, r.path, code)
			}
			continue
		}
		ownCode, _ := send(t, env, r.method, r.path, "Host: "+own)
		if ownCode == http.StatusMisdirectedRequest {
			t.Errorf("%s %s with the own host: HTTP 421", r.method, r.path)
		}
		code, _ := send(t, env, r.method, r.path, "Host: "+foreign)
		want(t, fmt.Sprintf("%s %s with a foreign host", r.method, r.path), code, 421, ownCode)
	}
}

// A refused request is one record in the access log, and the host, which
// the client chooses, is not in it.
func TestRefusedHostInAccessLog(t *testing.T) {
	env := harness.Start(t)
	before := strings.Count(env.Log.String(), "\n")
	code, _ := send(t, env, http.MethodGet, "/healthz%0Alevel=INFO", "Host: forged(status=200)&"+foreign)
	want(t, "foreign host", code, 421, 200)
	log := env.Log.String()
	if n := strings.Count(log, "\n") - before; n != 1 {
		t.Errorf("%d records for one request:\n%s", n, log)
	}
	if !harness.Secure {
		return
	}
	if !strings.Contains(log, `"status":421`) {
		t.Errorf("the refused request is not in the access log:\n%s", log)
	}
	if strings.Contains(log, "forged") || strings.Contains(log, foreign) {
		t.Errorf("the access log holds the foreign host:\n%s", log)
	}
}

// The secure build does not start without a usable public URL: it could not
// tell its own host.
func TestInvalidBaseURL(t *testing.T) {
	var cfg app.Config
	harness.Start(t, func(c *app.Config) { cfg = *c })
	for _, tc := range []struct{ url, message string }{
		{"", "does not start with https://"},
		{"events.example.org", "does not start with https://"},
		{"localhost:8080", "does not start with https://"},
		{"ftp://events.example.org", "does not start with https://"},
		{"https://", "has no host name"},
		{"https:///path", "has no host name"},
		{"http://:8080", "has no host name"},
		{"http://localhost:abc", "invalid port"},
		{"http://localhost:99999", "browsers do not send"},
		{"https://event s.example.org", "invalid character"},
		{"https://bücher.example", "browsers do not send"},
	} {
		cfg.BaseURL = tc.url
		a, err := app.New(cfg)
		if a != nil {
			_ = a.Close()
		}
		switch {
		case !harness.Secure && err != nil:
			t.Errorf("%q: %v", tc.url, err)
		case harness.Secure && (err == nil || !strings.Contains(err.Error(), tc.message) || !strings.Contains(err.Error(), "https://events.example.org")):
			t.Errorf("%q: error %v, want one with %q", tc.url, err, tc.message)
		}
	}
}

// The health check of the container image reaches the application under its
// public host, whatever that is.
func TestHealthcheckHost(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "gobreakx")
	tags := ""
	if harness.Secure {
		tags = "secure"
	}
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-tags", tags, "-o", bin, "../../cmd/gobreakx").CombinedOutput(); err != nil { //nolint:gosec // G204: fixed arguments
		t.Fatalf("building the command: %v\n%s", err, out)
	}
	host := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { host <- r.Host + r.URL.Path }))
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	for _, tc := range []struct{ base, secure string }{
		{"https://events.example.org", "events.example.org"},
		{"https://events.example.org:8443/", "events.example.org"},
		{"", "localhost"},
	} {
		cmd := exec.CommandContext(t.Context(), bin, "healthcheck") //nolint:gosec // G204: the binary built above
		cmd.Env = []string{"GBX_LISTEN=" + addr, "GBX_BASE_URL=" + tc.base}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("healthcheck with the public URL %q: %v\n%s", tc.base, err, out)
		}
		expected := addr
		if harness.Secure {
			expected = tc.secure
		}
		if got := <-host; got != expected+"/healthz" {
			t.Errorf("healthcheck with the public URL %q asked %q, want %q", tc.base, got, expected+"/healthz")
		}
	}
}
