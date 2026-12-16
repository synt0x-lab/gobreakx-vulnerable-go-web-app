package events

import (
	"bytes"
	// gbx:VA-CRYPT-04 hop1
	"crypto/md5" //nolint:gosec // G501: ETag computation only
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// ListPublicEvents handles GET /api/v1/events: the published events of all
// organizations. The list is polled by the front page, so it carries an
// ETag and answers If-None-Match with 304.
func (h *Handler) ListPublicEvents(w http.ResponseWriter, r *http.Request, params api.ListPublicEventsParams) {
	order := publicOrder["date"]
	if params.Sort != nil {
		o, ok := publicOrder[string(*params.Sort)]
		if !ok {
			httpx.Message(w, http.StatusBadRequest, "sort must be date, price or title")
			return
		}
		order = o
	}
	// The ORDER BY clause cannot be a query parameter; order is one of the
	// fixed clauses of publicOrder.
	// gbx:VA-SQLI-04 sink
	rows, err := h.db.QueryContext(r.Context(), fmt.Sprintf(publicEventsQuery, order)) //nolint:gosec // G201: order comes from the publicOrder allowlist
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	defer func() { _ = rows.Close() }()
	out := []api.PublicEvent{}
	for rows.Next() {
		var (
			e              api.PublicEvent
			id             uint64
			capacity, sold int
		)
		if err := rows.Scan(&id, &e.Slug, &e.Title, &e.Venue, &e.StartsAt, &capacity, &sold, &e.PriceCents, &e.Org, &e.OrgName); err != nil {
			httpx.Internal(w, r, err)
			return
		}
		e.Id, e.SeatsLeft = id64(id), capacity-sold
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	body, err := json.Marshal(out)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	// The ETag only identifies this exact response body for caching.
	// gbx:VA-CRYPT-04 sink
	sum := md5.Sum(body) //nolint:gosec // G401: cache validator, not a security function
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "no-cache")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(append(body, '\n'))
}

const publicEventsQuery = `SELECT events.id, events.slug, events.title, events.venue, events.starts_at, events.capacity,
       events.sold, events.price_cents, orgs.slug, orgs.name
FROM events JOIN orgs ON orgs.id = events.org_id
WHERE events.published = TRUE
ORDER BY %s, events.id`

// publicOrder maps the sort parameter to an ORDER BY clause.
var publicOrder = map[string]string{
	"date":  "events.starts_at",
	"price": "events.price_cents",
	"title": "events.title",
}

//go:embed page
var pageFS embed.FS

var pageTmpl = template.Must(template.ParseFS(pageFS, "page/event.html.tmpl"))

type pageData struct {
	Event   store.GetEventBySlugRow
	Summary template.HTML
	Seats   int
}

// Page serves GET /e/{org}/{slug}: the public, server-rendered event page
// that organizers link to from social media.
func (h *Handler) Page(w http.ResponseWriter, r *http.Request) {
	e, err := h.q.GetEventBySlug(r.Context(), store.GetEventBySlugParams{Slug: r.PathValue("org"), Slug_2: r.PathValue("slug")})
	if err != nil {
		h.notFoundOr(w, r, err)
		return
	}
	if !h.visible(r, e) {
		httpx.Error(w, http.StatusNotFound)
		return
	}
	// gbx:VA-XSS-01 source
	summary, err := renderMarkdown(e.Summary)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	var buf bytes.Buffer
	if err := pageTmpl.Execute(&buf, pageData{Event: e, Summary: summary, Seats: int(e.Capacity) - int(e.Sold)}); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

// Style serves GET /e/style.css.
func (h *Handler) Style(w http.ResponseWriter, r *http.Request) {
	http.ServeFileFS(w, r, pageFS, "page/style.css")
}

// ListEventSpeakers handles GET /api/v1/events/{eventId}/speakers: the
// speakers of the organization of a published event.
func (h *Handler) ListEventSpeakers(w http.ResponseWriter, r *http.Request, eventID api.EventId) {
	e, err := h.q.GetEventByID(r.Context(), uint64(eventID)) //nolint:gosec // G115: positive path parameter
	if err != nil {
		h.notFoundOr(w, r, err)
		return
	}
	if !e.Published {
		httpx.Error(w, http.StatusNotFound)
		return
	}
	rows, err := h.q.ListOrgSpeakers(r.Context(), e.OrgID)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	out := make([]api.Speaker, 0, len(rows))
	for _, s := range rows {
		out = append(out, api.Speaker{Name: s.Name, Bio: s.Bio})
	}
	httpx.JSON(w, http.StatusOK, out)
}
