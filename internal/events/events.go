// Package events manages an organization's events: listing and search,
// editing, import from a URL, the attendee list, the public event list and
// the public event page.
package events

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/audit"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/jobs"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// Handler serves the event routes.
type Handler struct {
	db     *sql.DB
	q      *store.Queries
	client *http.Client
	jobs   *jobs.Queue
	// previewKey signs the links that show a draft's public page.
	previewKey []byte
	baseURL    string
	// PartnerFeeds is the base URL of the partner's event feeds; see
	// ImportPartnerFeed.
	PartnerFeeds string
}

// New returns the events handler. client fetches imported event
// descriptions; jq sends the ticket confirmations; key (at least 32 bytes)
// signs preview links to baseURL.
func New(db *sql.DB, client *http.Client, jq *jobs.Queue, key []byte, baseURL string) *Handler {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("event-preview"))
	return &Handler{db: db, q: store.New(db), client: client, jobs: jq, previewKey: m.Sum(nil), baseURL: baseURL}
}

// ListOrgEvents handles GET /api/v1/orgs/{org}/events; with ?q= it searches
// the titles.
func (h *Handler) ListOrgEvents(w http.ResponseWriter, r *http.Request, _ api.Org, params api.ListOrgEventsParams) {
	m, _ := auth.MembershipFrom(r.Context())
	if params.Q != nil {
		h.search(w, r, m, params)
		return
	}
	rows, err := h.q.ListAllEvents(r.Context(), m.OrgID)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	out := make([]api.EventItem, 0, len(rows))
	for _, e := range rows {
		out = append(out, api.EventItem{Id: id64(e.ID), Title: e.Title, Venue: e.Venue, StartsAt: e.StartsAt})
	}
	httpx.JSON(w, http.StatusOK, out)
}

// scanItems reads id, title, venue, starts_at rows.
func scanItems(rows *sql.Rows) ([]api.EventItem, error) {
	defer func() { _ = rows.Close() }()
	out := []api.EventItem{}
	for rows.Next() {
		var it api.EventItem
		if err := rows.Scan(&it.Id, &it.Title, &it.Venue, &it.StartsAt); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// slugRE accepts lower-case words joined by single hyphens.
// gbx:VA-REDOS-01 sink
var slugRE = regexp.MustCompile(`^([a-z0-9]+(-[a-z0-9]+)*)+$`)

// validInput checks what the database does not: the slug format, a start
// time and non-negative numbers.
func validInput(in *api.EventInput) bool {
	return slugRE.MatchString(in.Slug) && len(in.Slug) <= 100 && !in.StartsAt.IsZero() &&
		in.Capacity >= 0 && in.Capacity <= 100000 && in.PriceCents >= 0 && in.PriceCents <= 10_000_000
}

// CreateEvent handles POST /api/v1/orgs/{org}/events.
func (h *Handler) CreateEvent(w http.ResponseWriter, r *http.Request, _ api.Org) {
	m, _ := auth.MembershipFrom(r.Context())
	u, _ := auth.UserFrom(r.Context())
	var in api.EventInput
	if !httpx.DecodeJSON(w, r, &in) {
		return
	}
	if !validInput(&in) {
		httpx.Error(w, http.StatusBadRequest)
		return
	}
	id, err := h.q.CreateEvent(r.Context(), store.CreateEventParams{
		OrgID: m.OrgID, Slug: in.Slug, Title: in.Title, Summary: in.Summary, Venue: in.Venue,
		StartsAt: in.StartsAt.UTC(), Published: in.Published, Capacity: uint32(in.Capacity), PriceCents: uint32(in.PriceCents), //nolint:gosec // G115: range checked by validInput
	})
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	audit.Log(r.Context(), h.q, u.ID, m.OrgID, "event.created", map[string]any{"event": id})
	h.writeEvent(w, r, m.OrgID, uint64(id), http.StatusCreated) //nolint:gosec // G115: AUTO_INCREMENT id
}

// GetOrgEvent handles GET /api/v1/orgs/{org}/events/{eventId}.
func (h *Handler) GetOrgEvent(w http.ResponseWriter, r *http.Request, _ api.Org, eventID api.EventId) {
	m, _ := auth.MembershipFrom(r.Context())
	h.writeEvent(w, r, m.OrgID, uint64(eventID), http.StatusOK) //nolint:gosec // G115: compared with AUTO_INCREMENT ids only
}

// UpdateEvent handles PUT /api/v1/orgs/{org}/events/{eventId}.
func (h *Handler) UpdateEvent(w http.ResponseWriter, r *http.Request, _ api.Org, eventID api.EventId) {
	m, _ := auth.MembershipFrom(r.Context())
	u, _ := auth.UserFrom(r.Context())
	var in api.EventInput
	if !httpx.DecodeJSON(w, r, &in) {
		return
	}
	if !validInput(&in) {
		httpx.Error(w, http.StatusBadRequest)
		return
	}
	id := uint64(eventID) //nolint:gosec // G115: compared with AUTO_INCREMENT ids only
	if _, err := h.q.GetEvent(r.Context(), store.GetEventParams{ID: id, OrgID: m.OrgID}); err != nil {
		h.notFoundOr(w, r, err)
		return
	}
	if err := h.q.UpdateEvent(r.Context(), store.UpdateEventParams{
		Title: in.Title, Summary: in.Summary, Venue: in.Venue, StartsAt: in.StartsAt.UTC(), Published: in.Published,
		Capacity: uint32(in.Capacity), PriceCents: uint32(in.PriceCents), ID: id, OrgID: m.OrgID, //nolint:gosec // G115: range checked by validInput
	}); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	audit.Log(r.Context(), h.q, u.ID, m.OrgID, "event.updated", map[string]any{"event": id})
	h.writeEvent(w, r, m.OrgID, id, http.StatusOK)
}

func (h *Handler) writeEvent(w http.ResponseWriter, r *http.Request, orgID, id uint64, status int) {
	e, err := h.q.GetEvent(r.Context(), store.GetEventParams{ID: id, OrgID: orgID})
	if err != nil {
		h.notFoundOr(w, r, err)
		return
	}
	httpx.JSON(w, status, api.Event{
		Id: id64(e.ID), Slug: e.Slug, Title: e.Title, Summary: e.Summary, Venue: e.Venue, StartsAt: e.StartsAt,
		Published: e.Published, Capacity: int(e.Capacity), Sold: int(e.Sold), PriceCents: int(e.PriceCents),
	})
}

func (h *Handler) notFoundOr(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, sql.ErrNoRows) {
		httpx.Error(w, http.StatusNotFound)
		return
	}
	httpx.Internal(w, r, err)
}

// ListAttendees handles GET /api/v1/orgs/{org}/events/{eventId}/attendees.
func (h *Handler) ListAttendees(w http.ResponseWriter, r *http.Request, _ api.Org, eventID api.EventId, params api.ListAttendeesParams) {
	m, _ := auth.MembershipFrom(r.Context())
	id := uint64(eventID) //nolint:gosec // G115: compared with AUTO_INCREMENT ids only
	if _, err := h.q.GetEvent(r.Context(), store.GetEventParams{ID: id, OrgID: m.OrgID}); err != nil {
		h.notFoundOr(w, r, err)
		return
	}
	page, perPage := 1, 50
	if params.Page != nil {
		page = max(*params.Page, 1)
	}
	if params.PerPage != nil {
		perPage = min(max(*params.PerPage, 1), 200)
	}
	total, err := h.q.CountAttendees(r.Context(), id)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	order := "tickets.id ASC"
	// gbx:VA-SQLI-02 source
	if params.Sort != nil {
		order = attendeeOrder(*params.Sort)
	}
	rows, err := attendeeRepo{h.db}.list(r.Context(), id, order, perPage, min((page-1)*perPage, 1<<30))
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	out := api.AttendeePage{Attendees: make([]api.Attendee, 0, len(rows)), Page: page, Total: int(total)}
	out.Pages = (out.Total + perPage - 1) / perPage
	for _, a := range rows {
		out.Attendees = append(out.Attendees, api.Attendee{TicketId: id64(a.ID), HolderName: a.HolderName, Email: a.Email, Status: string(a.Status)})
	}
	httpx.JSON(w, http.StatusOK, out)
}

func id64(id uint64) int64 { return int64(id) } //nolint:gosec // G115: AUTO_INCREMENT ids stay far below 2^63

// startOfDay is used by the import to default a missing start time.
func startOfDay(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour).Add(18 * time.Hour) }
