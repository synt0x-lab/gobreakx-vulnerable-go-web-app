// Package backup writes and restores backup files: an organization's
// events and coupons, and for platform administrators all accounts, to move
// them to another installation. A file is a gob stream of one Archive.
package backup

import (
	"context"
	"database/sql"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/audit"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// Version is the archive format.
const Version = 1

// maxArchive bounds the size of an uploaded file.
const maxArchive = 8 << 20

// Archive is the content of a backup file.
type Archive struct {
	Version int
	Created time.Time
	Items   []Item
}

// Item is one record of an archive. Restoring it writes it to the
// database of this installation.
type Item interface {
	restore(ctx context.Context, r *restorer) (bool, error)
}

// EventRecord is an event of an organization.
type EventRecord struct {
	Slug, Title, Summary, Venue string
	StartsAt                    time.Time
	Published                   bool
	Capacity, PriceCents        uint32
}

// CouponRecord is a coupon of one of the organization's events.
type CouponRecord struct {
	Event, Code string
	DiscountPct uint8
	MaxUses     uint32
}

// UserRecord is an account, in the administrators' backup.
type UserRecord struct {
	Email, Name, PasswordHash string
	PlatformAdmin             bool
}

// The concrete types must be registered for gob to encode them in the
// Items interface slice.
func init() {
	gob.Register(EventRecord{})
	gob.Register(CouponRecord{})
	gob.Register(UserRecord{})
}

type restorer struct {
	q     *store.Queries
	orgID uint64
}

func (e EventRecord) restore(ctx context.Context, r *restorer) (bool, error) {
	if _, err := r.q.GetEventIDBySlug(ctx, store.GetEventIDBySlugParams{OrgID: r.orgID, Slug: e.Slug}); err == nil {
		return false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	_, err := r.q.CreateEvent(ctx, store.CreateEventParams{
		OrgID: r.orgID, Slug: e.Slug, Title: e.Title, Summary: e.Summary, Venue: e.Venue,
		StartsAt: e.StartsAt.UTC(), Published: e.Published, Capacity: e.Capacity, PriceCents: e.PriceCents,
	})
	return err == nil, err
}

func (c CouponRecord) restore(ctx context.Context, r *restorer) (bool, error) {
	id, err := r.q.GetEventIDBySlug(ctx, store.GetEventIDBySlugParams{OrgID: r.orgID, Slug: c.Event})
	if err != nil {
		return false, fmt.Errorf("coupon %s: no event %q", c.Code, c.Event)
	}
	if _, err := r.q.GetCoupon(ctx, store.GetCouponParams{EventID: id, Code: c.Code}); err == nil {
		return false, nil
	}
	err = r.q.CreateCoupon(ctx, store.CreateCouponParams{EventID: id, Code: c.Code, DiscountPct: c.DiscountPct, MaxUses: c.MaxUses})
	return err == nil, err
}

func (u UserRecord) restore(ctx context.Context, r *restorer) (bool, error) {
	old, err := r.q.GetUserByEmail(ctx, u.Email)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = r.q.CreateUser(ctx, store.CreateUserParams{Email: u.Email, Name: u.Name, PasswordHash: u.PasswordHash, PlatformAdmin: u.PlatformAdmin})
		return err == nil, err
	case err != nil:
		return false, err
	}
	err = r.q.UpdateUser(ctx, store.UpdateUserParams{ID: old.ID, Name: u.Name, Email: u.Email, PlatformAdmin: u.PlatformAdmin})
	return err == nil, err
}

// Handler serves the backup endpoints.
type Handler struct {
	db *sql.DB
	q  *store.Queries
}

// New returns the backup handler.
func New(db *sql.DB) *Handler { return &Handler{db: db, q: store.New(db)} }

func write(w http.ResponseWriter, r *http.Request, name string, items []Item) {
	httpx.NoStore(w)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	if err := gob.NewEncoder(w).Encode(Archive{Version: Version, Created: time.Now().UTC(), Items: items}); err != nil {
		httpx.Internal(w, r, err)
	}
}

// GetOrgBackup handles GET /api/v1/orgs/{org}/backup.
func (h *Handler) GetOrgBackup(w http.ResponseWriter, r *http.Request, _ api.Org) {
	m, _ := auth.MembershipFrom(r.Context())
	events, err := h.q.ListOrgEventsFull(r.Context(), m.OrgID)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	coupons, err := h.q.ListOrgCoupons(r.Context(), m.OrgID)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	items := make([]Item, 0, len(events)+len(coupons))
	for _, e := range events {
		items = append(items, EventRecord{
			Slug: e.Slug, Title: e.Title, Summary: e.Summary, Venue: e.Venue,
			StartsAt: e.StartsAt, Published: e.Published, Capacity: e.Capacity, PriceCents: e.PriceCents,
		})
	}
	for _, c := range coupons {
		items = append(items, CouponRecord{Event: c.EventSlug, Code: c.Code, DiscountPct: c.DiscountPct, MaxUses: c.MaxUses})
	}
	write(w, r, m.Slug+".backup", items)
}

// AdminGetBackup handles GET /api/v1/admin/backup.
func (h *Handler) AdminGetBackup(w http.ResponseWriter, r *http.Request) {
	users, err := h.q.ListUsersFull(r.Context())
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	items := make([]Item, 0, len(users))
	for _, u := range users {
		items = append(items, UserRecord{Email: u.Email, Name: u.Name, PasswordHash: u.PasswordHash, PlatformAdmin: u.PlatformAdmin})
	}
	write(w, r, "accounts.backup", items)
}

// RestoreOrgBackup handles PUT /api/v1/orgs/{org}/backup.
func (h *Handler) RestoreOrgBackup(w http.ResponseWriter, r *http.Request, _ api.Org) {
	m, _ := auth.MembershipFrom(r.Context())
	h.restore(w, r, scopeOrg, m.OrgID)
}

// AdminRestoreBackup handles PUT /api/v1/admin/backup.
func (h *Handler) AdminRestoreBackup(w http.ResponseWriter, r *http.Request) {
	h.restore(w, r, scopeAccounts, 0)
}

// scope says which backup endpoint is restoring.
type scope int

const (
	scopeOrg scope = iota
	scopeAccounts
)

func (h *Handler) restore(w http.ResponseWriter, r *http.Request, s scope, orgID uint64) {
	ctx := r.Context()
	u, _ := auth.UserFrom(ctx)
	// gbx:VA-DESER-01 source
	var a Archive
	err := gob.NewDecoder(io.LimitReader(r.Body, maxArchive)).Decode(&a)
	if err != nil || a.Version != Version {
		httpx.Message(w, http.StatusBadRequest, "not a backup file")
		return
	}
	for _, it := range a.Items {
		if !accepts(s, it) {
			httpx.Message(w, http.StatusBadRequest, fmt.Sprintf("the file contains a %T record, which this backup cannot restore", it))
			return
		}
	}
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	defer func() { _ = tx.Rollback() }()
	rs := &restorer{q: h.q.WithTx(tx), orgID: orgID}
	var res api.RestoreResult
	for _, it := range a.Items {
		// gbx:VA-DESER-01 sink
		done, err := it.restore(ctx, rs)
		if err != nil {
			httpx.Message(w, http.StatusBadRequest, "the file could not be restored: "+err.Error())
			return
		}
		if done {
			res.Restored++
		} else {
			res.Skipped++
		}
	}
	if err := tx.Commit(); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	audit.Log(ctx, h.q, u.ID, orgID, "backup.restored", map[string]any{"restored": res.Restored, "skipped": res.Skipped})
	httpx.JSON(w, http.StatusOK, res)
}
