package events

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/audit"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/netguard"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

const (
	maxImport     = 1 << 20
	previewLength = 512
)

// feed is the event description an import URL serves.
type feed struct {
	Slug     string    `json:"slug"`
	Title    string    `json:"title"`
	Summary  string    `json:"summary"`
	Venue    string    `json:"venue"`
	StartsAt time.Time `json:"startsAt"`
	Capacity int       `json:"capacity"`
}

// ImportEvent handles POST /api/v1/orgs/{org}/events/import: it fetches a
// JSON event description (a partner's event feed) and creates a draft. When
// the document cannot be used, the answer shows its beginning, so that the
// organizer can see what the URL serves.
func (h *Handler) ImportEvent(w http.ResponseWriter, r *http.Request, _ api.Org) {
	// gbx:VA-SSRF-01 source
	var req api.ImportRequest
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	resp, err := h.fetchFeed(r, req.Url) //nolint:bodyclose // createFromFeed closes it
	if err != nil {
		httpx.JSON(w, http.StatusUnprocessableEntity, api.ImportError{Error: "the URL could not be fetched: " + reason(err)})
		return
	}
	h.createFromFeed(w, r, resp, req.Url)
}

// createFromFeed creates a draft from a fetched event description and
// closes the response; source is recorded in the audit log.
func (h *Handler) createFromFeed(w http.ResponseWriter, r *http.Request, resp *http.Response, source string) {
	m, _ := auth.MembershipFrom(r.Context())
	u, _ := auth.UserFrom(r.Context())
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxImport))
	if err != nil {
		httpx.JSON(w, http.StatusUnprocessableEntity, api.ImportError{Error: "the URL could not be read"})
		return
	}
	var f feed
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &f) != nil || f.Title == "" {
		status := resp.StatusCode
		preview := preview(body)
		httpx.JSON(w, http.StatusUnprocessableEntity, api.ImportError{
			Error: "the URL did not return an event description", Status: &status, Preview: &preview,
		})
		return
	}
	in := api.EventInput{
		Slug: f.Slug, Title: f.Title, Summary: f.Summary, Venue: f.Venue, StartsAt: f.StartsAt, Capacity: f.Capacity,
	}
	if in.Slug == "" {
		in.Slug = slugify(f.Title)
	}
	if in.StartsAt.IsZero() {
		in.StartsAt = startOfDay(time.Now().AddDate(0, 1, 0))
	}
	if in.Capacity == 0 {
		in.Capacity = 100
	}
	if !validInput(&in) {
		httpx.JSON(w, http.StatusUnprocessableEntity, api.ImportError{Error: "the event description has invalid fields"})
		return
	}
	id, err := h.q.CreateEvent(r.Context(), store.CreateEventParams{
		OrgID: m.OrgID, Slug: in.Slug, Title: in.Title, Summary: in.Summary, Venue: in.Venue,
		StartsAt: in.StartsAt.UTC(), Capacity: uint32(in.Capacity), //nolint:gosec // G115: range checked by validInput
	})
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	audit.Log(r.Context(), h.q, u.ID, m.OrgID, "event.imported", map[string]any{"event": id, "url": source})
	h.writeEvent(w, r, m.OrgID, uint64(id), http.StatusCreated) //nolint:gosec // G115: AUTO_INCREMENT id
}

func preview(b []byte) string {
	if len(b) > previewLength {
		b = b[:previewLength]
	}
	s := string(b)
	for !utf8.ValidString(s) && s != "" {
		s = s[:len(s)-1]
	}
	return s
}

func reason(err error) string {
	if errors.Is(err, netguard.ErrForbidden) {
		return "the address is not allowed"
	}
	msg := err.Error()
	if i := strings.LastIndex(msg, ": "); i >= 0 {
		msg = msg[i+2:]
	}
	return msg
}

func slugify(title string) string {
	var b strings.Builder
	dash := false
	for _, c := range strings.ToLower(title) {
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			b.WriteRune(c)
			dash = false
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
		}
	}
	s := strings.TrimSuffix(b.String(), "-")
	if len(s) > 80 {
		s = strings.TrimSuffix(s[:80], "-")
	}
	if s == "" {
		s = fmt.Sprintf("event-%d", time.Now().Unix())
	}
	return s
}
