// Package tickets sells tickets (with coupons and limited seats), shows them
// to their holders, checks them in at the door and takes the payment
// provider's notifications.
package tickets

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/audit"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// Notifier is told about paid tickets (the organization's webhooks).
type Notifier interface {
	Notify(ctx context.Context, orgID uint64, event string, data any) error
}

// Confirmer sends the confirmation of a paid ticket to its buyer.
type Confirmer interface {
	ConfirmTicket(ctx context.Context, ticketID uint64) error
}

// Handler serves the ticket routes.
type Handler struct {
	db          *sql.DB
	q           *store.Queries
	auth        *auth.Service
	notifier    Notifier
	confirmer   Confirmer
	redemptions redemptions
	// paymentSecret signs the payment provider's notifications.
	paymentSecret []byte
}

// New returns the tickets handler.
func New(db *sql.DB, a *auth.Service, n Notifier, c Confirmer, paymentSecret []byte) *Handler {
	q := store.New(db)
	return &Handler{db: db, q: q, auth: a, notifier: n, confirmer: c, redemptions: newRedemptions(q), paymentSecret: paymentSecret}
}

var errSoldOut = errors.New("sold out")

// BuyTicket handles POST /api/v1/events/{eventId}/tickets. A free ticket is
// paid at once; any other waits for the payment provider.
func (h *Handler) BuyTicket(w http.ResponseWriter, r *http.Request, eventID api.EventId) {
	u, _ := auth.UserFrom(r.Context())
	var order api.TicketOrder
	if !httpx.DecodeJSON(w, r, &order) {
		return
	}
	if order.HolderName == "" || len(order.HolderName) > 200 {
		httpx.Error(w, http.StatusBadRequest)
		return
	}
	e, err := h.q.GetEventByID(r.Context(), uint64(eventID)) //nolint:gosec // G115: compared with AUTO_INCREMENT ids only
	if errors.Is(err, sql.ErrNoRows) || err == nil && !e.Published {
		httpx.Error(w, http.StatusNotFound)
		return
	}
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	done, err := h.redeem(r.Context(), e, order.Coupon)
	var id uint64
	if err == nil {
		id, err = h.reserve(r.Context(), e, u.ID, order)
		done(err == nil)
	}
	switch {
	case errors.Is(err, errCouponUsedUp):
		httpx.Message(w, http.StatusConflict, "this coupon has been used up")
		return
	case errors.Is(err, errSoldOut):
		httpx.Message(w, http.StatusConflict, "sold out")
		return
	case errors.Is(err, errUnknownCoupon):
		httpx.Message(w, http.StatusBadRequest, "unknown coupon code")
		return
	case err != nil:
		httpx.Internal(w, r, err)
		return
	}
	t, err := h.q.GetTicket(r.Context(), id)
	if err == nil && t.Status == store.TicketsStatusPaid {
		err = h.confirmer.ConfirmTicket(r.Context(), id)
	}
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, ticket(t))
}

var errUnknownCoupon = errors.New("unknown coupon")

// price applies a coupon to the event price.
func (h *Handler) price(ctx context.Context, e store.Event, coupon *string) (uint32, error) {
	if coupon == nil || *coupon == "" {
		return e.PriceCents, nil
	}
	c, err := h.q.GetCoupon(ctx, store.GetCouponParams{EventID: e.ID, Code: *coupon})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, errUnknownCoupon
	}
	if err != nil {
		return 0, err
	}
	return e.PriceCents * uint32(100-min(c.DiscountPct, 100)) / 100, nil
}

func status(price uint32) store.TicketsStatus {
	if price == 0 {
		return store.TicketsStatusPaid
	}
	return store.TicketsStatusPending
}

// ListMyTickets handles GET /api/v1/tickets.
func (h *Handler) ListMyTickets(w http.ResponseWriter, r *http.Request) {
	u, _ := auth.UserFrom(r.Context())
	rows, err := h.q.ListUserTickets(r.Context(), u.ID)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	out := make([]api.TicketSummary, 0, len(rows))
	for _, t := range rows {
		out = append(out, api.TicketSummary{Id: int64(t.ID), Reference: t.Reference, PriceCents: int(t.PriceCents), EventTitle: t.EventTitle, StartsAt: t.StartsAt, HolderName: t.HolderName, Status: string(t.Status)}) //nolint:gosec // G115: AUTO_INCREMENT id
	}
	httpx.JSON(w, http.StatusOK, out)
}

// GetCheckinToken handles GET /api/v1/tickets/{ticketId}/checkin-token.
func (h *Handler) GetCheckinToken(w http.ResponseWriter, r *http.Request, ticketID api.TicketId) {
	u, _ := auth.UserFrom(r.Context())
	t, err := h.q.GetUserTicket(r.Context(), store.GetUserTicketParams{ID: uint64(ticketID), UserID: u.ID}) //nolint:gosec // G115: compared with AUTO_INCREMENT ids only
	if err != nil {
		notFoundOr(w, r, err)
		return
	}
	if t.Status != store.TicketsStatusPaid {
		httpx.Message(w, http.StatusConflict, "the ticket is not paid")
		return
	}
	httpx.JSON(w, http.StatusOK, api.Token{Token: h.auth.CheckinCode(t.ID)})
}

// CheckIn handles POST /api/v1/orgs/{org}/checkin: the door staff scans the
// ticket's code.
func (h *Handler) CheckIn(w http.ResponseWriter, r *http.Request, _ api.Org) {
	m, _ := auth.MembershipFrom(r.Context())
	u, _ := auth.UserFrom(r.Context())
	var req api.Token
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	id, ok := h.auth.VerifyCheckinCode(req.Token)
	if !ok {
		httpx.Message(w, http.StatusBadRequest, "invalid ticket code")
		return
	}
	t, err := h.q.GetTicket(r.Context(), id)
	if err != nil {
		notFoundOr(w, r, err)
		return
	}
	e, err := h.q.GetEventByID(r.Context(), t.EventID)
	if err != nil || e.OrgID != m.OrgID {
		httpx.Message(w, http.StatusBadRequest, "the ticket is for another organization's event")
		return
	}
	if t.Status != store.TicketsStatusPaid {
		httpx.Message(w, http.StatusConflict, "the ticket is "+string(t.Status))
		return
	}
	// The status check above only gives a friendly message. The update
	// checks it again, in the same statement that changes it, so two scans
	// of one code at the same moment cannot both let someone in.
	// gbx:VA-RACE-03 sink
	n, err := h.q.CheckInTicket(r.Context(), t.ID)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	if n == 0 {
		httpx.Message(w, http.StatusConflict, "the ticket is already checked in")
		return
	}
	audit.Log(r.Context(), h.q, u.ID, m.OrgID, "ticket.checked_in", map[string]any{"ticket": t.ID})
	t.Status = store.TicketsStatusCheckedIn
	httpx.JSON(w, http.StatusOK, ticket(t))
}

// PaymentNotify handles POST /api/v1/payments/notify, called by the
// payment provider with an HMAC-SHA256 signature of the body in X-Signature.
func (h *Handler) PaymentNotify(w http.ResponseWriter, r *http.Request, params api.PaymentNotifyParams) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest)
		return
	}
	sig := ""
	if params.XSignature != nil {
		sig = *params.XSignature
	}
	if !validSignature(h.paymentSecret, body, sig) {
		httpx.Error(w, http.StatusUnauthorized)
		return
	}
	var n api.PaymentNotification
	// gbx:VA-LOGIC-01 source
	if err := json.Unmarshal(body, &n); err != nil || !n.Status.Valid() {
		httpx.Error(w, http.StatusBadRequest)
		return
	}
	t, err := h.q.GetTicket(r.Context(), uint64(n.TicketId)) //nolint:gosec // G115: compared with AUTO_INCREMENT ids only
	if err != nil {
		notFoundOr(w, r, err)
		return
	}
	if t.Status != store.TicketsStatusPending {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	next, ok := settle(t, n)
	if !ok {
		httpx.Message(w, http.StatusConflict, "the amount does not match the ticket price")
		return
	}
	if _, err := h.q.SetTicketStatus(r.Context(), store.SetTicketStatusParams{Status: next, ID: t.ID}); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	if next == store.TicketsStatusPaid {
		e, err := h.q.GetEventByID(r.Context(), t.EventID)
		if err == nil {
			err = h.notifier.Notify(r.Context(), e.OrgID, "ticket.paid", map[string]any{"ticket": t.ID, "event": e.ID, "holder": t.HolderName})
		}
		if err == nil {
			err = h.confirmer.ConfirmTicket(r.Context(), t.ID)
		}
		if err != nil {
			httpx.Internal(w, r, err)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func ticket(t store.GetTicketRow) api.Ticket {
	return api.Ticket{
		Id: int64(t.ID), Reference: t.Reference, EventId: int64(t.EventID), EventTitle: t.EventTitle, StartsAt: t.StartsAt, Venue: t.Venue, //nolint:gosec // G115: AUTO_INCREMENT ids
		HolderName: t.HolderName, PriceCents: int(t.PriceCents), Status: api.TicketStatus(t.Status),
	}
}

func notFoundOr(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, sql.ErrNoRows) {
		httpx.Error(w, http.StatusNotFound)
		return
	}
	httpx.Internal(w, r, err)
}

func now() time.Time { return time.Now().UTC() }
