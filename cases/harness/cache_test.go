package harness_test

import (
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/cases/harness"
)

const (
	owner    = "olivia@example.org"
	attendee = "bob@example.org"
	admin    = "ada@example.org"

	slide = harness.Org + "/events/1/slides/fuzzing-intro.md"
)

// private lists the GET routes whose answer must not be stored, each with a
// request that it answers with 200 and a body: an error response with the
// header would prove nothing about the route.
var private = []struct{ pattern, path, as string }{
	{"/api/v1/me", "/api/v1/me", attendee},
	{"/api/v1/me/bio", "/api/v1/me/bio", attendee},
	{"/api/v1/events/{eventId}/speakers", "/api/v1/events/1/speakers", ""},
	{"/api/v1/tickets", "/api/v1/tickets", attendee},
	{"/api/v1/tickets/{ticketId}", "/api/v1/tickets/1", attendee},
	{"/api/v1/tickets/{ticketId}/checkin-token", "/api/v1/tickets/1/checkin-token", attendee},
	{"/api/v1/orgs/{org}/members", harness.Org + "/members", owner},
	{"/api/v1/orgs/{org}/reports/latest", harness.Org + "/reports/latest", owner},
	{"/api/v1/orgs/{org}/events", harness.Org + "/events", owner},
	{"/api/v1/orgs/{org}/events/{eventId}", harness.Org + "/events/1", owner},
	{"/api/v1/orgs/{org}/events/{eventId}/preview-link", harness.Org + "/events/4/preview-link", owner},
	{"/api/v1/orgs/{org}/events/{eventId}/attendees", harness.Org + "/events/1/attendees", owner},
	{"/api/v1/orgs/{org}/events/{eventId}/confirmation-mail", harness.Org + "/events/1/confirmation-mail", owner},
	{"/api/v1/orgs/{org}/events/{eventId}/slides", harness.Org + "/events/1/slides", owner},
	{"/api/v1/orgs/{org}/events/{eventId}/slides/{name}", slide, owner},
	{"/api/v1/orgs/{org}/webhooks", harness.Org + "/webhooks", owner},
	{"/api/v1/orgs/{org}/backup", harness.Org + "/backup", owner},
	{"/api/v1/admin/users", "/api/v1/admin/users", admin},
	{"/api/v1/admin/backup", "/api/v1/admin/backup", admin},
	{"/api/v1/admin/audit", "/api/v1/admin/audit", admin},
}

const publicList = "/api/v1/events"

// exceptions are the GET routes that do not answer with no-store, and why.
var exceptions = map[string]string{
	publicList:             "public; clients revalidate it with its ETag (TestCachedResponses)",
	"/e/style.css":         "a public, static file",
	"/e/{org}/{slug}":      "the public event page, no personal data",
	"/healthz":             "a fixed text",
	"/t/{ticketId}/cancel": "a redirect to the ticket list, no data",
}

// get sends a GET request with optional header name/value pairs and returns
// the response with its body read and closed, and the body.
func get(t *testing.T, c *http.Client, url string, header ...string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

func expect(t *testing.T, resp *http.Response, status int, cacheControl string) {
	t.Helper()
	if resp.StatusCode != status {
		t.Errorf("%s: %s, want %d", resp.Request.URL.Path, resp.Status, status)
	}
	if got := resp.Header.Values("Cache-Control"); !slices.Equal(got, []string{cacheControl}) {
		t.Errorf("%s (%s): Cache-Control %q, want %q", resp.Request.URL.Path, resp.Status, got, cacheControl)
	}
}

// Every GET route answers with no-store or is a named exception. A new
// route must be added to one of the two lists.
func TestNoStore(t *testing.T) {
	env := harness.Start(t)
	clients := map[string]*http.Client{"": env.Anonymous(t)}
	for _, u := range []string{owner, attendee, admin} {
		clients[u] = env.Client(t, u)
	}

	var routes, listed []string
	for _, r := range env.Routes {
		if p, ok := strings.CutPrefix(r, "GET "); ok {
			p, _, _ = strings.Cut(p, " ")
			routes = append(routes, p)
		}
	}
	for p := range exceptions {
		listed = append(listed, p)
	}
	for _, s := range private {
		listed = append(listed, s.pattern)
	}
	slices.Sort(routes)
	slices.Sort(listed)
	if !slices.Equal(routes, listed) {
		t.Errorf("the application has the GET routes\n%s\nthis test covers\n%s", strings.Join(routes, "\n"), strings.Join(listed, "\n"))
	}

	// The report is written by a background job.
	resp := harness.Do(t, clients[owner], http.MethodPost, env.URL+harness.Org+"/reports", "", nil)
	_ = resp.Body.Close()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		resp, _ := get(t, clients[owner], env.URL+harness.Org+"/reports/latest")
		if resp.StatusCode == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no report: %s", resp.Status)
		}
	}

	for _, s := range private {
		t.Run(s.pattern, func(t *testing.T) {
			resp, body := get(t, clients[s.as], env.URL+s.path)
			expect(t, resp, http.StatusOK, "no-store")
			if body == "" {
				t.Error("empty body")
			}
		})
	}
}

// Error responses are not stored either, also on the public list.
func TestNoStoreErrors(t *testing.T) {
	env := harness.Start(t)
	anon, bob, alice := env.Anonymous(t), env.Client(t, attendee), env.Client(t, "alice@example.org")
	for _, tt := range []struct {
		name, path string
		c          *http.Client
		status     int
	}{
		{"bad request", publicList + "?sort=nothing", anon, http.StatusBadRequest},
		{"bad parameter", "/api/v1/tickets/x", bob, http.StatusBadRequest},
		{"signed out", "/api/v1/me", anon, http.StatusUnauthorized},
		{"wrong role", harness.Org + "/backup", alice, http.StatusForbidden},
		{"not an administrator", "/api/v1/admin/backup", bob, http.StatusForbidden},
		{"no such ticket", "/api/v1/tickets/999", bob, http.StatusNotFound},
		{"no report yet", harness.Org + "/reports/latest", alice, http.StatusNotFound},
		{"no such slide", harness.Org + "/events/1/slides/none.md", alice, http.StatusNotFound},
		{"no such route", "/api/v1/none", anon, http.StatusNotFound},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp, _ := get(t, tt.c, env.URL+tt.path)
			expect(t, resp, tt.status, "no-store")
		})
	}
}

// Slides are served with http.ServeContent, which also answers range and
// conditional requests.
func TestNoStoreSlideRequests(t *testing.T) {
	env := harness.Start(t)
	c := env.Client(t, owner)
	full, body := get(t, c, env.URL+slide)
	expect(t, full, http.StatusOK, "no-store")

	part, got := get(t, c, env.URL+slide, "Range", "bytes=0-3")
	expect(t, part, http.StatusPartialContent, "no-store")
	if got != body[:4] {
		t.Errorf("range: %q, want %q", got, body[:4])
	}
	same, got := get(t, c, env.URL+slide, "If-Modified-Since", full.Header.Get("Last-Modified"))
	expect(t, same, http.StatusNotModified, "no-store")
	if got != "" {
		t.Errorf("304 with the body %q", got)
	}
	// net/http removes Cache-Control from its own error answers; this one
	// must not have any of the file in it.
	beyond, got := get(t, c, env.URL+slide, "Range", "bytes=100000-")
	if beyond.StatusCode != http.StatusRequestedRangeNotSatisfiable || got != "invalid range: failed to overlap\n" {
		t.Errorf("range beyond the end: %s %q", beyond.Status, got)
	}
}

// The public event list and the front end keep their own caching.
func TestCachedResponses(t *testing.T) {
	env := harness.Start(t)
	c := env.Anonymous(t)

	list, _ := get(t, c, env.URL+publicList)
	expect(t, list, http.StatusOK, "no-cache")
	etag := list.Header.Get("ETag")
	if etag == "" {
		t.Error("the public list has no ETag")
	}
	same, _ := get(t, c, env.URL+publicList, "If-None-Match", etag)
	expect(t, same, http.StatusNotModified, "no-cache")

	index, html := get(t, c, env.URL+"/")
	expect(t, index, http.StatusOK, "no-cache")
	asset := regexp.MustCompile(`/assets/[^"]+`).FindString(html)
	if asset == "" {
		t.Skip("the front end is not built (task web:build); its assets are not checked")
	}
	file, _ := get(t, c, env.URL+asset)
	expect(t, file, http.StatusOK, "public, max-age=31536000, immutable")
}
