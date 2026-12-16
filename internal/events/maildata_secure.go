//go:build secure

package events

import (
	"context"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/store"
)

// mailData is what a confirmation template sees. A template written by an
// organizer is code that runs on the server: it gets plain strings about
// the one ticket and event, with no methods to call and no way to reach
// the data layer or other objects of the application.
func (h *Handler) mailData(_ context.Context, _ store.Event, f mailFields) any {
	// gbx:VA-SSTI-01 hop1
	return f
}
