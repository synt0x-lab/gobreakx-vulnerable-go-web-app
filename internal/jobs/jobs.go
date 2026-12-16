// Package jobs is a small MySQL-backed job queue: jobs are rows, a worker
// claims one at a time with SELECT ... FOR UPDATE SKIP LOCKED and retries
// failed jobs with a growing delay.
package jobs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// Handler runs one job; payload is the JSON given to Enqueue.
type Handler func(ctx context.Context, payload json.RawMessage) error

// Queue enqueues and runs jobs.
type Queue struct {
	db       *sql.DB
	q        *store.Queries
	handlers map[string]Handler
	now      func() time.Time
}

// New returns a queue on db.
func New(db *sql.DB) *Queue {
	return &Queue{db: db, q: store.New(db), handlers: map[string]Handler{}, now: time.Now}
}

// Register sets the handler of a job kind.
func (jq *Queue) Register(kind string, h Handler) { jq.handlers[kind] = h }

// Enqueue adds a job that runs as soon as a worker is free.
func (jq *Queue) Enqueue(ctx context.Context, kind string, payload any) error {
	if _, ok := jq.handlers[kind]; !ok {
		return fmt.Errorf("jobs: no handler for %q", kind)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return jq.q.EnqueueJob(ctx, store.EnqueueJobParams{Kind: kind, Payload: b, RunAt: jq.now().UTC()})
}

// RunOnce runs at most one due job and reports whether there was one.
func (jq *Queue) RunOnce(ctx context.Context) (bool, error) {
	tx, err := jq.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	q := jq.q.WithTx(tx)
	job, err := q.ClaimJob(ctx, jq.now().UTC())
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	runErr := jq.run(ctx, job)
	if runErr == nil {
		err = q.FinishJob(ctx, job.ID)
	} else {
		slog.WarnContext(ctx, "job failed", "id", job.ID, "kind", job.Kind, "attempt", job.Attempts+1, "err", runErr)
		delay := time.Duration(1<<min(job.Attempts, 6)) * 10 * time.Second
		err = q.RetryJob(ctx, store.RetryJobParams{
			RunAt: jq.now().UTC().Add(delay), LastError: sql.NullString{String: runErr.Error(), Valid: true}, ID: job.ID,
		})
	}
	if err != nil {
		return true, err
	}
	return true, tx.Commit()
}

func (jq *Queue) run(ctx context.Context, job store.Job) (err error) {
	h, ok := jq.handlers[job.Kind]
	if !ok {
		return fmt.Errorf("no handler for %q", job.Kind)
	}
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("panic: %v", v)
		}
	}()
	return h(ctx, job.Payload)
}

// Work runs due jobs until ctx ends, polling every interval when idle.
func (jq *Queue) Work(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		for {
			ran, err := jq.RunOnce(ctx)
			if err != nil && ctx.Err() == nil {
				slog.ErrorContext(ctx, "job queue", "err", err)
			}
			if !ran || err != nil {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
