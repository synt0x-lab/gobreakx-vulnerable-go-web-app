//go:build practice && !secure

package practice

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/app"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/auth"
	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/seed"
)

// danaEmail is a practice account that is in no organization and whose
// password nobody knows: the data the cases lead to belongs to her.
const danaEmail = "dana.keller@example.org"

// metadataPath is a mock of an internal metadata service: it answers
// loopback requests only, so the application can reach it and a browser
// of another host cannot (SSRF-01).
const metadataPath = "/internal/metadata"

// plant adds the canary data to the demo data, once.
func (m *module) plant(ctx context.Context) error {
	db := m.cfg.DB
	var n int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE email = ?", danaEmail).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	hash, err := auth.HashPassword(rand.Text())
	if err != nil {
		return err
	}
	res, err := db.ExecContext(ctx, "INSERT INTO users (email, name, password_hash, bio) VALUES (?, 'Dana Keller', ?, ?)",
		danaEmail, hash, "Board member. "+m.flag("VA-SSTI-01"))
	if err != nil {
		return err
	}
	dana, err := res.LastInsertId()
	if err != nil {
		return err
	}
	var event int64
	if err := db.QueryRowContext(ctx, "SELECT id FROM events WHERE slug = 'go-fuzzing'").Scan(&event); err != nil {
		return fmt.Errorf("the demo data is missing: %w", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO tickets (reference, event_id, user_id, holder_name, price_cents, status, created_at)
		VALUES ('PRACTICE1', ?, ?, ?, 0, 'paid', UTC_TIMESTAMP(6))`, event, dana, "Dana Keller "+m.flag("VA-IDOR-01")); err != nil {
		return err
	}
	for slug, id := range map[string]string{"budget-review": "VA-SQLI-01", "speaker-dinner": "VA-EXC-01"} {
		if _, err := db.ExecContext(ctx, "UPDATE events SET summary = CONCAT(summary, '\n\nAgenda notes: ', ?) WHERE slug = ?", m.flag(id), slug); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(m.cfg.DataDir, "notes.txt"), []byte("Storage notes: "+m.flag("VA-TRAV-01")+"\n"), 0o600)
}

// tables in an order that deletes rows before the rows they refer to.
var tables = []string{
	"audit_log", "jobs", "webhooks", "slides", "reports", "event_mails", "tickets", "coupons",
	"events", "password_resets", "sessions", "memberships", "users", "orgs",
}

// reset deletes all data and creates the demo data again. DELETE, not
// TRUNCATE: new rows get new IDs, so nothing the running application
// keeps in memory applies to them.
func (m *module) reset(ctx context.Context) error {
	conn, err := m.cfg.DB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close() //nolint:errcheck // returned to the pool
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	for _, t := range tables {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+t); err != nil { //nolint:gosec // G202: fixed table names
			return errors.Join(err, tx.Rollback())
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	slides := app.SlidesDir(m.cfg.DataDir)
	if err := os.RemoveAll(slides); err != nil {
		return err
	}
	if err := os.MkdirAll(slides, 0o750); err != nil {
		return err
	}
	if err := seed.Demo(ctx, m.cfg.DB, slides); err != nil {
		return err
	}
	return m.plant(ctx)
}

func (m *module) metadata(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"instance": "app-1", "region": "local", "token": m.flag("VA-SSRF-01")})
}
