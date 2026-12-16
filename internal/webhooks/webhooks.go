// Package webhooks lets organizers register URLs that are told about their
// organization's events (for example a paid ticket), signed with a
// per-webhook secret.
package webhooks

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/audit"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/jobs"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/netguard"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// Kind is the job kind of a webhook delivery.
const Kind = "webhook"

// Handler serves the webhook routes and delivers notifications.
type Handler struct {
	q      *store.Queries
	jobs   *jobs.Queue
	client *http.Client
	allow  []string
}

// New returns the webhooks handler. Hosts in allow may be internal
// addresses (the development environment's own services).
func New(db *sql.DB, jq *jobs.Queue, allow []string) *Handler {
	h := &Handler{q: store.New(db), jobs: jq, client: newClient(allow), allow: allow}
	jq.Register(Kind, h.deliver)
	return h
}

// ListWebhooks handles GET /api/v1/orgs/{org}/webhooks.
func (h *Handler) ListWebhooks(w http.ResponseWriter, r *http.Request, _ api.Org) {
	m, _ := auth.MembershipFrom(r.Context())
	rows, err := h.q.ListWebhooks(r.Context(), m.OrgID)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	out := make([]api.Webhook, 0, len(rows))
	for _, wh := range rows {
		out = append(out, api.Webhook{Id: int64(wh.ID), Url: wh.Url, Secret: wh.Secret}) //nolint:gosec // G115: AUTO_INCREMENT id
	}
	httpx.JSON(w, http.StatusOK, out)
}

// CreateWebhook handles POST /api/v1/orgs/{org}/webhooks.
func (h *Handler) CreateWebhook(w http.ResponseWriter, r *http.Request, _ api.Org) {
	m, _ := auth.MembershipFrom(r.Context())
	u, _ := auth.UserFrom(r.Context())
	var in api.WebhookInput
	if !httpx.DecodeJSON(w, r, &in) {
		return
	}
	// gbx:VA-SSRF-02 source
	target, err := url.Parse(in.Url)
	if err != nil || target.Scheme != "https" && target.Scheme != "http" || target.Host == "" || len(in.Url) > 2000 {
		httpx.Message(w, http.StatusBadRequest, "the URL must be an http or https URL")
		return
	}
	if err := h.checkHost(r.Context(), target.Hostname()); err != nil {
		httpx.Message(w, http.StatusBadRequest, "the URL must point to a public host")
		return
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	secret := "whsec_" + hex.EncodeToString(buf)
	id, err := h.q.CreateWebhook(r.Context(), store.CreateWebhookParams{OrgID: m.OrgID, Url: in.Url, Secret: secret})
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	audit.Log(r.Context(), h.q, u.ID, m.OrgID, "webhook.created", map[string]any{"webhook": id, "url": in.Url})
	httpx.JSON(w, http.StatusCreated, api.Webhook{Id: id, Url: in.Url, Secret: secret})
}

type delivery struct {
	OrgID uint64          `json:"orgId"`
	Event string          `json:"event"`
	Data  json.RawMessage `json:"data"`
}

// Notify queues a notification for every webhook of the organization.
func (h *Handler) Notify(ctx context.Context, orgID uint64, event string, data any) error {
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	return h.jobs.Enqueue(ctx, Kind, delivery{OrgID: orgID, Event: event, Data: b})
}

func (h *Handler) deliver(ctx context.Context, payload json.RawMessage) error {
	var d delivery
	if err := json.Unmarshal(payload, &d); err != nil {
		return err
	}
	hooks, err := h.q.ListWebhooks(ctx, d.OrgID)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{"event": d.Event, "data": d.Data, "sentAt": time.Now().UTC()})
	if err != nil {
		return err
	}
	var firstErr error
	for _, wh := range hooks {
		if err := h.post(ctx, wh, body); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (h *Handler) post(ctx context.Context, wh store.Webhook, body []byte) error {
	m := hmac.New(sha256.New, []byte(wh.Secret))
	m.Write(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, wh.Url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Signature", hex.EncodeToString(m.Sum(nil)))
	// gbx:VA-SSRF-02 sink
	resp, err := h.client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook %d: %w", wh.ID, err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook %d: HTTP %d", wh.ID, resp.StatusCode)
	}
	return nil
}

// checkHost rejects a host name that resolves to a non-public address, so
// that a mistyped internal URL fails when the webhook is registered rather
// than at the first delivery.
func (h *Handler) checkHost(ctx context.Context, host string) error {
	if slices.Contains(h.allow, host) {
		return nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return err
	}
	for _, a := range addrs {
		if !netguard.Public(a) {
			return netguard.ErrForbidden
		}
	}
	return nil
}
