package events

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

func (h *Handler) previewMAC(eventID uint64) []byte {
	m := hmac.New(sha256.New, h.previewKey)
	m.Write([]byte(strconv.FormatUint(eventID, 10)))
	return m.Sum(nil)
}

// draftHidden reports whether the public page of an unpublished event must
// stay hidden from a request with the given preview token. A token that is
// not hex is an error.
func (h *Handler) draftHidden(e store.GetEventBySlugRow, token string) (bool, error) {
	if e.Published {
		return false, nil
	}
	if token == "" {
		return true, nil
	}
	got, err := hex.DecodeString(token)
	if err != nil {
		return true, err
	}
	return !hmac.Equal(got, h.previewMAC(e.ID)), nil
}

// GetPreviewLink handles GET /api/v1/orgs/{org}/events/{eventId}/preview-link:
// a link to the public page that works before the event is published, to
// share with speakers and sponsors.
func (h *Handler) GetPreviewLink(w http.ResponseWriter, r *http.Request, _ api.Org, eventID api.EventId) {
	e, ok := h.orgEvent(w, r, eventID)
	if !ok {
		return
	}
	m, _ := auth.MembershipFrom(r.Context())
	u := h.baseURL + "/e/" + url.PathEscape(m.Slug) + "/" + url.PathEscape(e.Slug) + "?preview=" + hex.EncodeToString(h.previewMAC(e.ID))
	httpx.JSON(w, http.StatusOK, api.Link{Url: u})
}
