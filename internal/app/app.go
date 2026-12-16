// Package app assembles the HTTP application.
package app

import (
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/admin"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/backup"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/events"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/jobs"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/mail"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/netguard"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/orgs"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/reports"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/slides"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/tickets"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/web"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/webhooks"
)

// Config is what the application needs from its environment.
type Config struct {
	DB *sql.DB
	// DataDir holds uploaded files (DataDir/slides/<event>/<name>).
	DataDir string
	// BaseURL is the public URL, used in e-mail links.
	BaseURL string
	// Key signs API tokens and ticket codes; at least 32 bytes.
	Key []byte
	// PaymentSecret is shared with the payment provider.
	PaymentSecret []byte
	// Mailer sends e-mail from the job queue.
	Mailer mail.Sender
	// OutboundAllow lists host names that imports and webhooks may reach
	// even though they resolve to internal addresses.
	OutboundAllow []string
	// PartnerFeeds is the base URL of the partner's event feeds, ending in
	// a slash; empty disables importing a partner feed by name.
	PartnerFeeds string
	// OIDC enables sign-in through an OpenID Connect provider.
	OIDC auth.OIDCConfig
	// AccessLog receives one record per request; nil means slog.Default().
	AccessLog *slog.Logger
}

// App is the assembled application.
type App struct {
	http.Handler
	Routes *httpx.Routes
	// Ops serves runtime profiles to platform administrators; serve it on
	// a separate loopback listener only.
	Ops http.Handler
	// Jobs is the background job queue; run its worker next to the server.
	Jobs    *jobs.Queue
	closers []io.Closer
}

// SlidesDir returns the slide storage directory below dataDir.
func SlidesDir(dataDir string) string { return filepath.Join(dataDir, "slides") }

// Aliases give the embedded handlers distinct field names.
type (
	eventsAPI   = events.Handler
	ticketsAPI  = tickets.Handler
	slidesAPI   = slides.Handler
	webhooksAPI = webhooks.Handler
	adminAPI    = admin.Handler
	orgsAPI     = orgs.Handler
	reportsAPI  = reports.Handler
	backupAPI   = backup.Handler
)

// server implements the generated API interface with the feature handlers.
type server struct {
	*auth.Service
	*eventsAPI
	*ticketsAPI
	*slidesAPI
	*webhooksAPI
	*adminAPI
	*orgsAPI
	*reportsAPI
	*backupAPI
}

func (server) Healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "ok\n")
}

var _ api.ServerInterface = server{}

// policies is the access policy of every generated API route.
var policies = map[string]httpx.Policy{
	"POST /api/v1/session":                                               httpx.Public,
	"DELETE /api/v1/session":                                             httpx.Public,
	"GET /api/v1/me":                                                     httpx.User,
	"PATCH /api/v1/me":                                                   httpx.User,
	"GET /api/v1/orgs/{org}/members":                                     httpx.Organizer,
	"PATCH /api/v1/orgs/{org}":                                           httpx.Owner,
	"POST /api/v1/orgs/{org}/reports":                                    httpx.Organizer,
	"GET /api/v1/orgs/{org}/reports/latest":                              httpx.Organizer,
	"POST /api/v1/orgs/{org}/members":                                    httpx.Owner,
	"PATCH /api/v1/admin/users/{userId}":                                 httpx.Admin,
	"POST /api/v1/password-reset":                                        httpx.Public,
	"POST /api/v1/password-reset/confirm":                                httpx.Public,
	"POST /api/v1/tokens":                                                httpx.User,
	"GET /api/v1/events":                                                 httpx.Public,
	"GET /api/v1/events/{eventId}/speakers":                              httpx.Public,
	"PUT /api/v1/me/bio":                                                 httpx.User,
	"GET /api/v1/me/bio":                                                 httpx.User,
	"POST /api/v1/events/{eventId}/tickets":                              httpx.User,
	"GET /api/v1/tickets":                                                httpx.User,
	"GET /api/v1/tickets/{ticketId}":                                     httpx.User,
	"DELETE /api/v1/tickets/{ticketId}":                                  httpx.User,
	"GET /api/v1/tickets/{ticketId}/checkin-token":                       httpx.User,
	"POST /api/v1/payments/notify":                                       httpx.Public,
	"GET /api/v1/orgs/{org}/events":                                      httpx.Member,
	"POST /api/v1/orgs/{org}/events":                                     httpx.Organizer,
	"POST /api/v1/orgs/{org}/events/import":                              httpx.Organizer,
	"POST /api/v1/orgs/{org}/events/import-partner":                      httpx.Organizer,
	"POST /api/v1/orgs/{org}/events/bulk":                                httpx.Organizer,
	"GET /api/v1/orgs/{org}/events/{eventId}/preview-link":               httpx.Organizer,
	"GET /api/v1/orgs/{org}/events/{eventId}":                            httpx.Member,
	"PUT /api/v1/orgs/{org}/events/{eventId}":                            httpx.Organizer,
	"GET /api/v1/orgs/{org}/events/{eventId}/attendees":                  httpx.Organizer,
	"GET /api/v1/orgs/{org}/events/{eventId}/confirmation-mail":          httpx.Organizer,
	"PUT /api/v1/orgs/{org}/events/{eventId}/confirmation-mail":          httpx.Organizer,
	"POST /api/v1/orgs/{org}/events/{eventId}/confirmation-mail/preview": httpx.Organizer,
	"GET /api/v1/orgs/{org}/events/{eventId}/slides":                     httpx.Member,
	"POST /api/v1/orgs/{org}/events/{eventId}/slides":                    httpx.Speaker,
	"GET /api/v1/orgs/{org}/events/{eventId}/slides/{name}":              httpx.Member,
	"POST /api/v1/orgs/{org}/checkin":                                    httpx.Organizer,
	"GET /api/v1/orgs/{org}/webhooks":                                    httpx.Organizer,
	"POST /api/v1/orgs/{org}/webhooks":                                   httpx.Organizer,
	"GET /api/v1/admin/users":                                            httpx.Admin,
	"GET /api/v1/admin/backup":                                           httpx.Admin,
	"PUT /api/v1/admin/backup":                                           httpx.Admin,
	"GET /api/v1/orgs/{org}/backup":                                      httpx.Owner,
	"PUT /api/v1/orgs/{org}/backup":                                      httpx.Owner,
	"GET /api/v1/admin/audit":                                            httpx.Admin,
	"GET /healthz":                                                       httpx.Public,
}

// New builds the application.
func New(cfg Config) (*App, error) {
	if cfg.Mailer == nil {
		cfg.Mailer = mail.Log{}
	}
	if cfg.AccessLog == nil {
		cfg.AccessLog = slog.Default()
	}
	if len(cfg.PaymentSecret) == 0 {
		return nil, errors.New("app: payment secret is not set")
	}
	jq := jobs.New(cfg.DB)
	jq.Register(mail.Kind, mail.Job(cfg.Mailer))
	outbound := netguard.Client(10*time.Second, cfg.OutboundAllow)

	authn, err := auth.NewService(cfg.DB, jq, auth.Config{Key: cfg.Key, BaseURL: cfg.BaseURL, OIDC: cfg.OIDC})
	if err != nil {
		return nil, err
	}
	sl, err := slides.New(cfg.DB, SlidesDir(cfg.DataDir))
	if err != nil {
		return nil, err
	}
	ev := events.New(cfg.DB, outbound, jq, cfg.Key, cfg.BaseURL)
	ev.PartnerFeeds = cfg.PartnerFeeds
	hooks := webhooks.New(cfg.DB, jq, cfg.OutboundAllow)
	srv := server{
		Service:     authn,
		eventsAPI:   ev,
		ticketsAPI:  tickets.New(cfg.DB, authn, hooks, ev, cfg.PaymentSecret),
		slidesAPI:   sl,
		webhooksAPI: hooks,
		adminAPI:    admin.New(cfg.DB),
		orgsAPI:     orgs.New(cfg.DB),
		reportsAPI:  reports.New(cfg.DB, jq),
		backupAPI:   backup.New(cfg.DB),
	}

	routes := httpx.NewRoutes(authn.Guard)
	table := httpx.NewTable(routes, policies)
	api.HandlerWithOptions(srv, api.StdHTTPServerOptions{BaseRouter: table, ErrorHandlerFunc: httpx.BadParam})
	table.Check()
	routes.Handle("GET /e/style.css", httpx.Public, ev.Style)
	routes.Handle("GET /e/{org}/{slug}", httpx.Public, ev.Page)
	routes.Handle("GET /t/{ticketId}/cancel", httpx.User, srv.CancelLink)
	if err := authn.Register(routes); err != nil {
		return nil, err
	}
	debugRoutes(routes)
	routes.Handle("/api/", httpx.Public, func(w http.ResponseWriter, _ *http.Request) { httpx.Error(w, http.StatusNotFound) })
	routes.Handle("/", httpx.Public, web.Handler().ServeHTTP)

	var h http.Handler = routes
	h = http.NewCrossOriginProtection().Handler(h)
	h = cors(h)
	h = securityHeaders(h)
	h = accessLog(cfg.AccessLog, h)
	h = recoverer(h)
	a := &App{Handler: h, Routes: routes, Ops: recoverer(opsHandler(authn.Guard)), Jobs: jq, closers: []io.Closer{sl}}
	for _, ext := range extensions {
		if err := ext(cfg, a); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// extensions are optional modules that a build tag compiles in; each may
// add routes and wrap the handler. The default builds have none.
var extensions []func(Config, *App) error

// RegisterExtension adds an optional module. Call it from an init function.
func RegisterExtension(f func(Config, *App) error) { extensions = append(extensions, f) }

// Close releases resources held by the application.
func (a *App) Close() error {
	for _, c := range a.closers {
		if err := c.Close(); err != nil {
			return err
		}
	}
	return nil
}

// csp is the Content-Security-Policy of every response: same-origin
// scripts and styles only, no inline code, no framing.
const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(v)
				}
				slog.ErrorContext(r.Context(), "panic", "method", r.Method, "path", r.URL.Path, "panic", v)
				httpx.Error(w, http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// statusWriter remembers the status code for the access log.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
