// Package reports prepares the ticket sales report of an organization in
// the background and serves the latest one as CSV.
package reports

import (
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/jobs"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// Kind is the job kind of a report.
const Kind = "report"

// Handler serves the report routes and runs the report job.
type Handler struct {
	db   *sql.DB
	q    *store.Queries
	jobs *jobs.Queue
}

// New returns the reports handler and registers its job.
func New(db *sql.DB, jq *jobs.Queue) *Handler {
	h := &Handler{db: db, q: store.New(db), jobs: jq}
	jq.Register(Kind, h.run)
	return h
}

type request struct {
	OrgID uint64 `json:"orgId"`
}

// RequestReport handles POST /api/v1/orgs/{org}/reports.
func (h *Handler) RequestReport(w http.ResponseWriter, r *http.Request, _ string) {
	m, _ := auth.MembershipFrom(r.Context())
	if err := h.jobs.Enqueue(r.Context(), Kind, request{OrgID: m.OrgID}); err != nil {
		httpx.Internal(w, r, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// GetReport handles GET /api/v1/orgs/{org}/reports/latest.
func (h *Handler) GetReport(w http.ResponseWriter, r *http.Request, _ string) {
	m, _ := auth.MembershipFrom(r.Context())
	rep, err := h.q.GetReport(r.Context(), m.OrgID)
	if errors.Is(err, sql.ErrNoRows) {
		httpx.Message(w, http.StatusNotFound, "no report yet")
		return
	}
	if err != nil {
		httpx.Internal(w, r, err)
		return
	}
	httpx.NoStore(w)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="ticket-sales.csv"`)
	_, _ = w.Write([]byte(rep.Body))
}

// run builds the report: one row per event with the organizer's name, so
// that reports of several organizations can be put into one sheet.
func (h *Handler) run(ctx context.Context, payload json.RawMessage) error {
	var req request
	if err := json.Unmarshal(payload, &req); err != nil {
		return err
	}
	org, err := h.q.GetOrg(ctx, req.OrgID)
	if err != nil {
		return err
	}
	rows, err := h.salesRows(ctx, org)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var b strings.Builder
	cw := csv.NewWriter(&b)
	_ = cw.Write([]string{"organizer", "event", "starts", "tickets"})
	for rows.Next() {
		var (
			organizer, title string
			starts           time.Time
			sold             int64
		)
		if err := rows.Scan(&organizer, &title, &starts, &sold); err != nil {
			return err
		}
		_ = cw.Write([]string{organizer, title, starts.UTC().Format(time.RFC3339), strconv.FormatInt(sold, 10)})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	cw.Flush()
	return h.q.SaveReport(ctx, store.SaveReportParams{OrgID: org.ID, CreatedAt: time.Now().UTC(), Body: b.String()})
}
