// Package audit records security-relevant actions in the audit log.
package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// Log writes an audit entry. A failure is logged, not returned: the action
// itself has already happened.
func Log(ctx context.Context, q *store.Queries, actor, org uint64, action string, detail map[string]any) {
	if detail == nil {
		detail = map[string]any{}
	}
	b, err := json.Marshal(detail)
	if err == nil {
		err = q.AddAudit(ctx, store.AddAuditParams{
			At: time.Now().UTC(), ActorID: id(actor), OrgID: id(org), Action: action, Detail: b,
		})
	}
	if err != nil {
		slog.ErrorContext(ctx, "audit log", "action", action, "err", err)
	}
}

func id(v uint64) sql.NullInt64 {
	if v == 0 {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(v), Valid: true} //nolint:gosec // G115: AUTO_INCREMENT ids
}
