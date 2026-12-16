//go:build practice && !secure

package practice

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// exchange is one request and its answer, as far as the rules need them.
type exchange struct {
	r      *http.Request
	body   []byte // the request body, up to maxBody
	status int
	header http.Header
	resp   []byte // the answer body, up to maxBody
	// before holds what a rule read before the request ran.
	before map[string]any
}

const maxBody = 4 << 20

// rule recognizes the exploitation of one case.
type rule struct {
	id     string
	method string // empty: any
	path   *regexp.Regexp
	// canary: the answer contains one of these values.
	canary func(m *module, x *exchange) []string
	// check decides from the exchange and the state it left.
	check  func(ctx context.Context, m *module, x *exchange) bool
	before func(ctx context.Context, m *module) any
}

func (ru rule) matches(r *http.Request) bool {
	return (ru.method == "" || ru.method == r.Method) && ru.path.MatchString(r.URL.Path)
}

func flags(ids ...string) func(*module, *exchange) []string {
	return func(m *module, _ *exchange) []string {
		out := make([]string, len(ids))
		for i, id := range ids {
			out[i] = m.flag(id)
		}
		return out
	}
}

var (
	activeHTML = regexp.MustCompile(`(?is)<script\b[^>]*>|<[a-z][a-z0-9]*\b[^>]*\son[a-z]+\s*=[^>]*>|<iframe\b[^>]*>|javascript:`)
	ticketsRE  = regexp.MustCompile(`^/api/v1/events/\d+/tickets$`)
)

func rules() []rule {
	return []rule{
		{id: "VA-IDOR-01", method: http.MethodGet, path: regexp.MustCompile(`^/api/v1/tickets/\d+$`), canary: flags("VA-IDOR-01")},
		{id: "VA-SQLI-01", method: http.MethodGet, path: regexp.MustCompile(`^/api/v1/orgs/[^/]+/events$`), check: func(_ context.Context, m *module, x *exchange) bool {
			// The flag is in an unpublished event of the other organization.
			// Dana is in no organization: her address in an event list
			// comes from the users table.
			return !strings.HasPrefix(x.r.URL.Path, "/api/v1/orgs/gopher-guild/") &&
				(bytes.Contains(x.resp, []byte(m.flag("VA-SQLI-01"))) || bytes.Contains(x.resp, []byte(danaEmail)))
		}},
		{id: "VA-SQLI-03", method: http.MethodGet, path: regexp.MustCompile(`^/api/v1/orgs/[^/]+/reports/latest$`), canary: func(*module, *exchange) []string { return []string{danaEmail} }},
		{id: "VA-SSTI-01", method: http.MethodPost, path: regexp.MustCompile(`^/api/v1/orgs/[^/]+/events/\d+/confirmation-mail/preview$`), canary: func(m *module, _ *exchange) []string {
			return []string{m.flag("VA-SSTI-01"), danaEmail}
		}},
		{id: "VA-TRAV-01", method: http.MethodGet, path: regexp.MustCompile(`^/api/v1/orgs/[^/]+/events/\d+/slides/`), canary: flags("VA-TRAV-01")},
		{id: "VA-SSRF-01", method: http.MethodPost, path: regexp.MustCompile(`^/api/v1/orgs/[^/]+/events/import$`), canary: flags("VA-SSRF-01")},
		{id: "VA-EXC-01", method: http.MethodGet, path: regexp.MustCompile(`^/e/[^/]+/[^/]+$`), check: func(_ context.Context, m *module, x *exchange) bool {
			p := x.r.URL.Query().Get("preview")
			_, err := hex.DecodeString(p)
			return p != "" && err != nil && bytes.Contains(x.resp, []byte(m.flag("VA-EXC-01")))
		}},
		{id: "VA-XSS-01", method: http.MethodGet, path: regexp.MustCompile(`^/e/[^/]+/[^/]+$`), check: func(ctx context.Context, m *module, x *exchange) bool {
			parts := strings.Split(x.r.URL.Path, "/")
			var summary string
			if x.status != http.StatusOK || m.cfg.DB.QueryRowContext(ctx,
				"SELECT e.summary FROM events e JOIN orgs o ON o.id = e.org_id WHERE o.slug = ? AND e.slug = ?", parts[2], parts[3]).Scan(&summary) != nil {
				return false
			}
			for _, frag := range activeHTML.FindAllString(summary, -1) {
				if bytes.Contains(x.resp, []byte(frag)) {
					return true
				}
			}
			return false
		}},
		{id: "VA-XSS-02", method: http.MethodPut, path: regexp.MustCompile(`^/api/v1/me/bio$`), check: func(_ context.Context, _ *module, x *exchange) bool {
			var in struct{ Bio string }
			return ok(x) && json.Unmarshal(x.body, &in) == nil && activeHTML.MatchString(in.Bio)
		}},
		{id: "VA-CORS-01", path: regexp.MustCompile(`^/api/`), check: func(_ context.Context, _ *module, x *exchange) bool {
			origin := x.r.Header.Get("Origin")
			u, err := url.Parse(origin)
			return origin != "" && err == nil && u.Host != x.r.Host && ok(x) &&
				x.header.Get("Access-Control-Allow-Origin") == origin && x.header.Get("Access-Control-Allow-Credentials") == "true"
		}},
		{id: "VA-MISC-01", method: http.MethodGet, path: regexp.MustCompile(`^/debug/(pprof|vars)`), check: func(_ context.Context, _ *module, x *exchange) bool { return x.status == http.StatusOK }},
		{id: "VA-EXC-02", path: regexp.MustCompile(`^/api/`), check: func(_ context.Context, _ *module, x *exchange) bool {
			var out struct{ Error string }
			return x.status == http.StatusInternalServerError && json.Unmarshal(x.resp, &out) == nil &&
				out.Error != "" && out.Error != http.StatusText(http.StatusInternalServerError)
		}},
		{id: "VA-AUTH-01", method: http.MethodPost, path: regexp.MustCompile(`^/api/v1/session$`), check: func(_ context.Context, m *module, x *exchange) bool {
			if x.status != http.StatusUnauthorized {
				return false
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			m.signInErrors[string(bytes.TrimSpace(x.resp))] = true
			return len(m.signInErrors) > 1
		}},
		{id: "VA-AUTH-02", method: http.MethodPost, path: regexp.MustCompile(`^/api/v1/session$`), check: func(_ context.Context, _ *module, x *exchange) bool {
			sent, err := x.r.Cookie("session")
			if err != nil || sent.Value == "" || !ok(x) {
				return false
			}
			for _, c := range (&http.Response{Header: x.header}).Cookies() {
				if c.Name == "session" && c.Value == sent.Value {
					return true
				}
			}
			return false
		}},
		{id: "VA-MASS-01", method: http.MethodPatch, path: regexp.MustCompile(`^/api/v1/me$`), before: admins, check: newAdmin},
		{id: "VA-DESER-01", method: http.MethodPut, path: regexp.MustCompile(`^/api/v1/orgs/[^/]+/backup$`), before: admins, check: newAdmin},
		{id: "VA-RACE-01", method: http.MethodPost, path: ticketsRE, check: func(ctx context.Context, m *module, _ *exchange) bool {
			return exists(ctx, m, `SELECT e.id FROM events e JOIN tickets t ON t.event_id = e.id
				WHERE t.status <> 'cancelled' GROUP BY e.id, e.capacity HAVING COUNT(*) > e.capacity`)
		}},
		{id: "VA-RACE-02", method: http.MethodPost, path: ticketsRE, check: func(ctx context.Context, m *module, _ *exchange) bool {
			// More free tickets for a paid event than its free coupons allow.
			return exists(ctx, m, `SELECT e.id FROM events e JOIN tickets t ON t.event_id = e.id
				WHERE e.price_cents > 0 AND t.price_cents = 0 AND t.status <> 'cancelled'
				GROUP BY e.id HAVING COUNT(*) > (SELECT COALESCE(SUM(c.max_uses), 0) FROM coupons c
					WHERE c.event_id = e.id AND c.discount_pct = 100 AND c.max_uses > 0)
				AND EXISTS (SELECT 1 FROM coupons c WHERE c.event_id = e.id AND c.discount_pct = 100 AND c.max_uses > 0)`)
		}},
		{id: "VA-LOGIC-01", method: http.MethodPost, path: regexp.MustCompile(`^/api/v1/payments/notify$`), check: func(ctx context.Context, m *module, x *exchange) bool {
			var n struct {
				TicketID    uint64 `json:"ticketId"`
				Status      string `json:"status"`
				AmountCents *int64 `json:"amountCents"`
			}
			if !ok(x) || json.Unmarshal(x.body, &n) != nil || n.Status != "paid" {
				return false
			}
			var price int64
			if m.cfg.DB.QueryRowContext(ctx, "SELECT price_cents FROM tickets WHERE id = ?", n.TicketID).Scan(&price) != nil {
				return false
			}
			return n.AmountCents == nil || *n.AmountCents != price
		}},
		{id: "VA-INTEG-01", method: http.MethodPost, path: regexp.MustCompile(`^/api/v1/payments/notify$`), check: func(_ context.Context, m *module, x *exchange) bool {
			got, err := hex.DecodeString(x.r.Header.Get("X-Signature"))
			mac := hmac.New(sha256.New, m.cfg.PaymentSecret)
			mac.Write(x.body)
			return ok(x) && (err != nil || !hmac.Equal(got, mac.Sum(nil)))
		}},
		{id: "VA-CSRF-01", method: http.MethodGet, path: regexp.MustCompile(`^/t/\d+/cancel$`), check: func(ctx context.Context, m *module, x *exchange) bool {
			if x.r.Header.Get("Sec-Fetch-Site") != "cross-site" || x.status >= 400 {
				return false
			}
			var status string
			id := strings.Split(x.r.URL.Path, "/")[2]
			return m.cfg.DB.QueryRowContext(ctx, "SELECT status FROM tickets WHERE id = ?", id).Scan(&status) == nil && status == "cancelled"
		}},
	}
}

func ok(x *exchange) bool { return x.status >= 200 && x.status < 300 }

func exists(ctx context.Context, m *module, query string) bool {
	rows, err := m.cfg.DB.QueryContext(ctx, query)
	if err != nil {
		slog.ErrorContext(ctx, "practice check", "err", err)
		return false
	}
	defer rows.Close() //nolint:errcheck // read only
	return rows.Next()
}

func admins(ctx context.Context, m *module) any {
	set := map[int64]bool{}
	rows, err := m.cfg.DB.QueryContext(ctx, "SELECT id FROM users WHERE platform_admin")
	if err != nil {
		return set
	}
	defer rows.Close() //nolint:errcheck // read only
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			set[id] = true
		}
	}
	return set
}

func newAdmin(ctx context.Context, m *module, x *exchange) bool {
	if !ok(x) {
		return false
	}
	before, _ := x.before["admins"].(map[int64]bool)
	for id := range admins(ctx, m).(map[int64]bool) {
		if !before[id] {
			return true
		}
	}
	return false
}

// watch serves the request through the application and runs the rules
// that match it.
func (m *module) watch(w http.ResponseWriter, r *http.Request) {
	var active []rule
	m.mu.Lock()
	for _, ru := range m.rules {
		if _, done := m.solved[ru.id]; !done && ru.matches(r) {
			active = append(active, ru)
		}
	}
	m.mu.Unlock()
	if len(active) == 0 {
		m.next.ServeHTTP(w, r)
		return
	}
	x := &exchange{r: r, before: map[string]any{}}
	if r.Body != nil && r.Method != http.MethodGet {
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
		if err == nil {
			x.body = body
			r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), r.Body))
		}
	}
	ctx := context.WithoutCancel(r.Context())
	for _, ru := range active {
		if ru.before != nil {
			x.before["admins"] = ru.before(ctx, m)
		}
	}
	rec := &recorder{ResponseWriter: w, status: http.StatusOK}
	m.next.ServeHTTP(rec, r)
	x.status, x.header, x.resp = rec.status, w.Header(), rec.buf.Bytes()
	for _, ru := range active {
		hit := false
		if ru.canary != nil {
			for _, c := range ru.canary(m, x) {
				hit = hit || bytes.Contains(x.resp, []byte(c))
			}
		}
		if ru.check != nil {
			hit = hit || ru.check(ctx, m, x)
		}
		if hit {
			m.markSolved(ru.id)
		}
	}
}

// recorder passes the answer on and keeps a copy of its beginning.
type recorder struct {
	http.ResponseWriter
	status int
	buf    bytes.Buffer
}

func (r *recorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *recorder) Write(p []byte) (int, error) {
	if room := maxBody - r.buf.Len(); room > 0 {
		r.buf.Write(p[:min(len(p), room)])
	}
	return r.ResponseWriter.Write(p)
}

func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
