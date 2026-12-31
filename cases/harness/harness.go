// Package harness starts the assembled application for exploit tests: a
// TLS httptest server around app.New, backed by a fresh MySQL database and
// the demo seed.
//
// GBX_TEST_DSN must name a MySQL account that may create databases, without
// a database name, e.g. root:gobreakx-root@tcp(127.0.0.1:3316)/ (task
// test:cases sets it for the development database).
package harness

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/app"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/db"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/mail"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/seed"
)

// Env is a running application.
type Env struct {
	URL string
	// OpsURL is the operator listener (runtime profiles).
	OpsURL  string
	DataDir string
	DB      *sql.DB
	// Routes are the registered patterns with their policies, for example
	// "GET /api/v1/me user".
	Routes []string
	// Mail holds the e-mail the application sent.
	Mail *mail.Memory
	// Log holds the access log.
	Log *SyncBuffer
	// PaymentSecret is the secret shared with the payment provider.
	PaymentSecret []byte
	srv           *httptest.Server
}

// SyncBuffer is a bytes.Buffer safe for concurrent use.
type SyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *SyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// String returns the content written so far.
func (b *SyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Option changes the application configuration of one test.
type Option func(*app.Config)

// Reachable lets outbound requests (imports, webhooks) connect to host
// although it resolves to a loopback address. Tests use it for a server
// that stands for a public host on the internet.
func Reachable(host string) Option {
	return func(c *app.Config) { c.OutboundAllow = append(c.OutboundAllow, host) }
}

// Start runs the application for the duration of the test.
func Start(t *testing.T, opts ...Option) *Env {
	t.Helper()
	dsn := os.Getenv("GBX_TEST_DSN")
	if dsn == "" {
		t.Fatal("GBX_TEST_DSN is not set; run the exploit tests with `task test:cases`")
	}
	ctx := context.Background()
	admin, err := db.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })

	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatal(err)
	}
	name := "gbx_test_" + hex.EncodeToString(suffix)
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.ExecContext(context.Background(), "DROP DATABASE "+name) })

	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DBName = name
	conn, err := db.Open(ctx, cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := db.Migrate(ctx, conn); err != nil {
		t.Fatal(err)
	}
	data := t.TempDir()
	if err := seed.Demo(ctx, conn, app.SlidesDir(data)); err != nil {
		t.Fatal(err)
	}
	env := &Env{DataDir: data, DB: conn, Mail: &mail.Memory{}, Log: &SyncBuffer{}, PaymentSecret: randomBytes(t)}
	// The address of the server is the application's public URL.
	env.srv = httptest.NewUnstartedServer(nil)
	t.Cleanup(func() { _ = env.srv.Listener.Close() })
	acfg := app.Config{
		DB: conn, DataDir: data, BaseURL: "https://" + env.srv.Listener.Addr().String(), Key: randomBytes(t),
		PaymentSecret: env.PaymentSecret, Mailer: env.Mail,
		AccessLog: slog.New(slog.NewJSONHandler(env.Log, nil)),
	}
	for _, o := range opts {
		o(&acfg)
	}
	a, err := app.New(acfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	env.Routes = a.Routes.Policies()
	wctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Jobs.Work(wctx, 50*time.Millisecond); close(done) }()
	env.srv.Config.Handler = a
	env.srv.StartTLS()
	env.URL = env.srv.URL
	ops := httptest.NewTLSServer(a.Ops)
	env.OpsURL = ops.URL
	t.Cleanup(func() { env.srv.Close(); ops.Close(); stop(); <-done })
	return env
}

func randomBytes(t *testing.T) []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// Anonymous returns an HTTPS client with an empty cookie jar.
func (e *Env) Anonymous(t *testing.T) *http.Client {
	t.Helper()
	c := *e.srv.Client()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Jar = jar
	return &c
}

// Client returns an HTTPS client signed in as the demo user with the given
// e-mail address.
func (e *Env) Client(t *testing.T, email string) *http.Client {
	t.Helper()
	c := e.Anonymous(t)
	body := `{"email":"` + email + `","password":"` + seed.DemoPassword + `"}`
	resp := Do(t, c, http.MethodPost, e.URL+"/api/v1/session", "application/json", strings.NewReader(body))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sign-in as %s: HTTP %d", email, resp.StatusCode)
	}
	return c
}

// Expect asserts the outcome of an exploit attempt for the build under
// test: a real case succeeds only in the vulnerable build, a trap never.
func Expect(t *testing.T, trap, succeeded bool, evidence string) {
	t.Helper()
	want := !trap && !Secure
	build := "vulnerable"
	if Secure {
		build = "secure"
	}
	switch {
	case succeeded && !want:
		t.Fatalf("exploit succeeded in the %s build, but must fail there; evidence: %s", build, evidence)
	case !succeeded && want:
		t.Fatalf("exploit failed in the %s build, but must succeed there; evidence: %s", build, evidence)
	}
	t.Logf("%s build: exploit succeeded=%v, as expected (%s)", build, succeeded, evidence)
}

// Do sends a request with the test's context; contentType may be empty.
func Do(t *testing.T, c *http.Client, method, url, contentType string, body io.Reader) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// Get is Do for a GET request.
func Get(t *testing.T, c *http.Client, url string) *http.Response {
	t.Helper()
	return Do(t, c, http.MethodGet, url, "", nil)
}

// JSON sends a request with a JSON body (nil for none) and decodes a JSON
// answer into out when out is not nil. It returns the response with its
// body read and closed, and the raw body.
func JSON(t *testing.T, c *http.Client, method, url string, body, out any) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	ct := ""
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, ct = bytes.NewReader(b), "application/json"
	}
	resp := Do(t, c, method, url, ct, r)
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if out != nil && len(raw) > 0 && resp.StatusCode < 300 {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s %s: decoding %q: %v", method, url, raw, err)
		}
	}
	return resp, raw
}

// Org is the path of the demo organization's API.
const Org = "/api/v1/orgs/breakpoint"

// PaidTicket buys a ticket for the paid demo event as bob@example.org and
// confirms the payment the way the payment provider does, with a signed
// notification. The paid ticket triggers the organization's webhooks.
func (e *Env) PaidTicket(t *testing.T) int64 {
	t.Helper()
	c := e.Client(t, "bob@example.org")
	var ticket struct{ ID int64 }
	resp, body := JSON(t, c, http.MethodPost, e.URL+"/api/v1/events/3/tickets", map[string]string{"holderName": "Bob Attendee"}, &ticket)
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		t.Fatalf("buying a ticket: %s %s", resp.Status, body)
	}
	if code := e.Notify(t, ticket.ID, 4900); code >= 300 {
		t.Fatalf("payment notification: HTTP %d", code)
	}
	return ticket.ID
}

// Notify sends the payment provider's signed notification that amountCents
// were paid for a ticket, and returns the HTTP status of the answer.
func (e *Env) Notify(t *testing.T, ticketID, amountCents int64) int {
	t.Helper()
	note, err := json.Marshal(map[string]any{"ticketId": ticketID, "amountCents": amountCents, "status": "paid"})
	if err != nil {
		t.Fatal(err)
	}
	m := hmac.New(sha256.New, e.PaymentSecret)
	m.Write(note)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.URL+"/api/v1/payments/notify", bytes.NewReader(note))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Signature", hex.EncodeToString(m.Sum(nil)))
	resp, err := e.Anonymous(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// Received collects requests that a test server receives.
type Received struct {
	mu   sync.Mutex
	reqs []string
	ch   chan struct{}
}

// NewReceived returns an empty collector.
func NewReceived() *Received { return &Received{ch: make(chan struct{}, 64)} }

// Add records one request.
func (r *Received) Add(s string) {
	r.mu.Lock()
	r.reqs = append(r.reqs, s)
	r.mu.Unlock()
	r.ch <- struct{}{}
}

// Wait waits up to d for the first request and returns what was received.
func (r *Received) Wait(d time.Duration) []string {
	select {
	case <-r.ch:
	case <-time.After(d):
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.reqs)
}
