package events

import (
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
)

// feedNameRE is the form of the partner's feed names: rust-meetup.json.
var feedNameRE = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*\.json$`)

// partnerClient fetches partner feeds. It does not follow redirects: the
// feed must be at the configured address itself.
var partnerClient = &http.Client{
	Timeout:       10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// ImportPartnerFeed handles POST /api/v1/orgs/{org}/events/import-partner:
// like ImportEvent, but the organizer names one of the partner's feeds
// instead of giving a URL. The partner runs on the internal network, which
// is why its address is configured and the name is only ever one path
// segment below it.
func (h *Handler) ImportPartnerFeed(w http.ResponseWriter, r *http.Request, _ api.Org) {
	if h.PartnerFeeds == "" {
		httpx.Error(w, http.StatusNotFound)
		return
	}
	// gbx:VA-SSRF-03 source
	var req api.PartnerFeedRequest
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if !feedNameRE.MatchString(req.Feed) {
		httpx.JSON(w, http.StatusUnprocessableEntity, api.ImportError{Error: "not a feed name"})
		return
	}
	u := h.PartnerFeeds + url.PathEscape(req.Feed)
	out, err := http.NewRequestWithContext(r.Context(), http.MethodGet, u, nil)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	out.Header.Set("Accept", "application/json")
	// gbx:VA-SSRF-03 sink
	resp, err := partnerClient.Do(out) //nolint:bodyclose // createFromFeed closes it
	if err != nil {
		httpx.JSON(w, http.StatusUnprocessableEntity, api.ImportError{Error: "the partner did not answer"})
		return
	}
	h.createFromFeed(w, r, resp, u)
}
