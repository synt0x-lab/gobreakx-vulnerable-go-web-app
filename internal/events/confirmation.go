package events

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"text/template"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/mail"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// defaultConfirmation is the ticket confirmation of an event whose
// organizers have not written their own.
const defaultConfirmation = `Hello {{.HolderName}},

your ticket {{.Reference}} for {{.EventTitle}} is confirmed.

When: {{.StartsAt}}
Where: {{.Venue}}

See you there!
{{.OrgName}}
`

// mailFields are the values a confirmation template can use.
type mailFields struct {
	HolderName string
	Reference  string
	EventTitle string
	StartsAt   string
	Venue      string
	OrgName    string
}

func fieldsFor(e store.Event, orgName, holder, ref string) mailFields {
	return mailFields{
		HolderName: holder, Reference: ref, EventTitle: e.Title,
		StartsAt: e.StartsAt.UTC().Format("Mon, 2 Jan 2006 15:04 MST"), Venue: e.Venue, OrgName: orgName,
	}
}

// maxMail is the largest rendered confirmation.
const maxMail = 16 << 10

var errTooLong = errors.New("the rendered mail is too long")

type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxMail {
		return 0, errTooLong
	}
	return b.Buffer.Write(p)
}

// renderMail executes a confirmation template with data.
func renderMail(src string, data any) (string, error) {
	t, err := template.New("confirmation").Option("missingkey=error").Parse(src)
	if err != nil {
		return "", err
	}
	var b limitedBuffer
	// gbx:VA-SSTI-01 sink
	if err := t.Execute(&b, data); err != nil {
		return "", err
	}
	return b.String(), nil
}

func (h *Handler) template(ctx context.Context, eventID uint64) (string, error) {
	tmpl, err := h.q.GetConfirmationTemplate(ctx, eventID)
	if errors.Is(err, sql.ErrNoRows) {
		return defaultConfirmation, nil
	}
	return tmpl, err
}

// GetConfirmationMail handles GET /api/v1/orgs/{org}/events/{eventId}/confirmation-mail.
func (h *Handler) GetConfirmationMail(w http.ResponseWriter, r *http.Request, _ api.Org, eventID api.EventId) {
	e, ok := h.orgEvent(w, r, eventID)
	if !ok {
		return
	}
	tmpl, err := h.template(r.Context(), e.ID)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, api.MailTemplate{Template: tmpl})
}

// SetConfirmationMail handles PUT /api/v1/orgs/{org}/events/{eventId}/confirmation-mail.
func (h *Handler) SetConfirmationMail(w http.ResponseWriter, r *http.Request, _ api.Org, eventID api.EventId) {
	e, ok := h.orgEvent(w, r, eventID)
	if !ok {
		return
	}
	var req api.MailTemplate
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if _, err := h.preview(r, e, req.Template); err != nil {
		httpx.Message(w, http.StatusBadRequest, "the template does not work: "+err.Error())
		return
	}
	if err := h.q.SetConfirmationTemplate(r.Context(), store.SetConfirmationTemplateParams{EventID: e.ID, Template: req.Template}); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, req)
}

// PreviewConfirmationMail handles POST
// /api/v1/orgs/{org}/events/{eventId}/confirmation-mail/preview: the mail
// as a sample attendee would get it.
func (h *Handler) PreviewConfirmationMail(w http.ResponseWriter, r *http.Request, _ api.Org, eventID api.EventId) {
	e, ok := h.orgEvent(w, r, eventID)
	if !ok {
		return
	}
	var req api.MailTemplate
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	// gbx:VA-SSTI-01 source
	body, err := h.preview(r, e, req.Template)
	if err != nil {
		httpx.Message(w, http.StatusBadRequest, "the template does not work: "+err.Error())
		return
	}
	httpx.JSON(w, http.StatusOK, api.MailPreview{Body: body})
}

func (h *Handler) preview(r *http.Request, e store.Event, tmpl string) (string, error) {
	if len(tmpl) > 8000 {
		return "", errors.New("the template is longer than 8000 characters")
	}
	m, _ := auth.MembershipFrom(r.Context())
	f := fieldsFor(e, m.Name, "Ada Example", "BP-SAMPLE1")
	return renderMail(tmpl, h.mailData(r.Context(), e, f))
}

// orgEvent loads an event of the request's organization.
func (h *Handler) orgEvent(w http.ResponseWriter, r *http.Request, eventID api.EventId) (store.Event, bool) {
	m, _ := auth.MembershipFrom(r.Context())
	e, err := h.q.GetEvent(r.Context(), store.GetEventParams{ID: uint64(eventID), OrgID: m.OrgID}) //nolint:gosec // G115: compared with AUTO_INCREMENT ids only
	if err != nil {
		h.notFoundOr(w, r, err)
		return store.Event{}, false
	}
	return e, true
}

// ConfirmTicket sends the confirmation of a ticket to its buyer.
func (h *Handler) ConfirmTicket(ctx context.Context, ticketID uint64) error {
	t, err := h.q.GetTicket(ctx, ticketID)
	if err != nil {
		return err
	}
	e, err := h.q.GetEventByID(ctx, t.EventID)
	if err != nil {
		return err
	}
	org, err := h.q.GetOrg(ctx, e.OrgID)
	if err != nil {
		return err
	}
	buyer, err := h.q.GetUser(ctx, t.UserID)
	if err != nil {
		return err
	}
	tmpl, err := h.template(ctx, e.ID)
	if err != nil {
		return err
	}
	body, err := renderMail(tmpl, h.mailData(ctx, e, fieldsFor(e, org.Name, t.HolderName, t.Reference)))
	if err != nil {
		// A template that broke after it was saved must not cost the
		// attendee their confirmation.
		body, err = renderMail(defaultConfirmation, fieldsFor(e, org.Name, t.HolderName, t.Reference))
		if err != nil {
			return err
		}
	}
	body += fmt.Sprintf("\n\nCannot come? Cancel your ticket: %s/t/%d/cancel\n", h.baseURL, t.ID)
	return h.jobs.Enqueue(ctx, mail.Kind, mail.Message{To: buyer.Email, Subject: "Your ticket for " + e.Title, Body: body})
}
