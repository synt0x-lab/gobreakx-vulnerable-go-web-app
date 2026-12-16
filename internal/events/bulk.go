package events

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/api"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/audit"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

var bulkHeader = []string{"slug", "title", "venue", "starts_at", "capacity", "price_cents"}

// BulkCreateEvents handles POST /api/v1/orgs/{org}/events/bulk: a CSV file
// of events, created as drafts in one transaction.
func (h *Handler) BulkCreateEvents(w http.ResponseWriter, r *http.Request, _ api.Org) {
	data, ok := readUpload(w, r)
	if !ok {
		return
	}
	events, err := parseBulk(data)
	if err != nil {
		httpx.Message(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	m, _ := auth.MembershipFrom(ctx)
	u, _ := auth.UserFrom(ctx)
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	defer func() { _ = tx.Rollback() }()
	q := h.q.WithTx(tx)
	out := make([]api.EventItem, 0, len(events))
	for i, in := range events {
		id, err := q.CreateEvent(ctx, store.CreateEventParams{
			OrgID: m.OrgID, Slug: in.Slug, Title: in.Title, Venue: in.Venue, StartsAt: in.StartsAt.UTC(),
			Capacity: uint32(in.Capacity), PriceCents: uint32(in.PriceCents), //nolint:gosec // G115: range checked by validInput
		})
		if err != nil {
			httpx.Message(w, http.StatusBadRequest, fmt.Sprintf("line %d: the slug %q is taken", i+2, in.Slug))
			return
		}
		out = append(out, api.EventItem{Id: id, Title: in.Title, Venue: in.Venue, StartsAt: in.StartsAt.UTC()})
	}
	if err := tx.Commit(); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	audit.Log(ctx, h.q, u.ID, m.OrgID, "event.bulk_created", map[string]any{"events": len(out)})
	httpx.JSON(w, http.StatusOK, out)
}

func parseBulk(data []byte) ([]api.EventInput, error) {
	cr := csv.NewReader(bytes.NewReader(data))
	cr.FieldsPerRecord = len(bulkHeader)
	head, err := cr.Read()
	if err != nil || strings.Join(head, ",") != strings.Join(bulkHeader, ",") {
		return nil, errors.New("the first line must be " + strings.Join(bulkHeader, ","))
	}
	var out []api.EventInput
	for line := 2; ; line++ {
		rec, err := cr.Read()
		if errors.Is(err, csv.ErrFieldCount) || err == nil && len(out) >= 500 {
			return nil, fmt.Errorf("line %d: expected %d fields, at most 500 events", line, len(bulkHeader))
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		in := api.EventInput{Slug: rec[0], Title: rec[1], Venue: rec[2]}
		in.StartsAt, err = time.Parse(time.RFC3339, rec[3])
		if err == nil {
			in.Capacity, err = strconv.Atoi(rec[4])
		}
		if err == nil {
			in.PriceCents, err = strconv.Atoi(rec[5])
		}
		if err != nil || in.Title == "" || !validInput(&in) {
			return nil, fmt.Errorf("line %d: not a valid event", line)
		}
		out = append(out, in)
	}
	if len(out) == 0 {
		return nil, errors.New("no events in the file")
	}
	return out, nil
}
